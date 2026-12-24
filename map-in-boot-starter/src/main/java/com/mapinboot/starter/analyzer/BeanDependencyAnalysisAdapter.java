package com.mapinboot.starter.analyzer;

import com.mapinboot.core.analysis.AbstractAnalysisAdapter;
import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisResult;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.graph.StableIdGenerator;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

// Spring Bean 선언·의존성·Proxy Fact 관계 분석
public class BeanDependencyAnalysisAdapter extends AbstractAnalysisAdapter {
    private static final String BEAN_KIND = MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION;
    private static final String SITE_KIND = MapInBootConstants.FrameworkObjectKind.INJECTION_SITE;
    private static final String PROXY_KIND = MapInBootConstants.FrameworkObjectKind.PROXY_EXPOSURE;
    private static final String FACTORY_ROLE = "FACTORY";
    private static final String PRODUCT_ROLE = "FACTORY_PRODUCT";
    private static final String SCOPED_TARGET_ROLE = "SCOPED_TARGET";

    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public BeanDependencyAnalysisAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_BEAN_DEPENDENCY, "Spring Bean 의존성과 Proxy 관계 분석",
                Set.of(MapInBootConstants.FactType.FRAMEWORK_OBJECT));
    }

    // 수집된 실제 Bean 메타데이터 기반 관계 분석
    @Override
    public AnalysisResult analyze(AnalysisContext context) {
        if (context == null || context.collectionReport() == null || context.serviceId() == null
                || context.serviceId().isBlank()) {
            return new AnalysisResult(id(), List.of(), List.of(), AnalysisStatus.UNKNOWN,
                    List.of(diagnostic("Bean 분석 실행 문맥 부재")));
        }

        List<Fact> frameworkFacts = context.collectionReport().facts().stream()
                .filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type()))
                .toList();
        Map<String, Fact> factBySubject = new TreeMap<>();
        frameworkFacts.forEach(fact -> factBySubject.put(fact.subjectKey(), fact));
        List<Fact> registrations = frameworkFacts.stream()
                .filter(fact -> BEAN_KIND.equals(fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                .sorted(Comparator.comparing(Fact::subjectKey)).toList();
        List<Fact> sites = frameworkFacts.stream()
                .filter(fact -> SITE_KIND.equals(fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                .sorted(Comparator.comparing(Fact::subjectKey)).toList();
        List<Fact> proxies = frameworkFacts.stream()
                .filter(fact -> PROXY_KIND.equals(fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                .sorted(Comparator.comparing(Fact::subjectKey)).toList();

        List<Relation> relations = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        boolean partial = false;
        AnalysisStatus collectorStatus = context.collectionReport().statusByAdapter()
                .get(MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION);
        if (collectorStatus == AnalysisStatus.UNKNOWN) {
            return new AnalysisResult(id(), List.of(), List.of(), AnalysisStatus.UNKNOWN,
                    List.of(diagnostic("Bean 등록 수집 결과 확인 불가")));
        }
        partial = collectorStatus == AnalysisStatus.PARTIAL;

        for (Fact registration : registrations) {
            if (!applicationRegistration(registration)) continue;
            String role = registration.attributes().get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE);
            if (FACTORY_ROLE.equals(role)) {
                Fact product = find(registrations, owner(registration),
                        registration.attributes().get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME),
                        PRODUCT_ROLE);
                if (product != null) {
                    relations.add(relation(context.serviceId(), registration, product,
                            MapInBootConstants.FrameworkRelationKind.MANAGES, Confidence.CONFIRMED,
                            List.of(registration, product)));
                }
            }
            partial |= addNamedRelations(context.serviceId(), registration, registrations,
                    MapInBootConstants.FrameworkObjectAttribute.DEPENDS_ON_COUNT,
                    MapInBootConstants.FrameworkObjectAttribute.DEPENDS_ON_PREFIX,
                    MapInBootConstants.FrameworkRelationKind.DEPENDS_ON, "declared depends-on", relations, diagnostics);
            partial |= addNamedRelations(context.serviceId(), registration, registrations,
                    MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_COUNT,
                    MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_PREFIX,
                    MapInBootConstants.FrameworkRelationKind.MANAGES, "container dependency", relations, diagnostics);
        }

        for (Fact site : sites) {
            Fact ownerBean = factBySubject.get(site.attributes().get("ownerSubjectKey"));
            if (ownerBean == null) {
                partial = true;
                diagnostics.add(diagnostic("주입 지점 소유 Bean Fact 부재"));
                continue;
            }
            if (!applicationRegistration(ownerBean)) continue;
            relations.add(relation(context.serviceId(), ownerBean, site,
                    MapInBootConstants.FrameworkRelationKind.DECLARES_INJECTION_SITE, Confidence.CONFIRMED,
                    List.of(ownerBean, site)));

            if (Boolean.parseBoolean(site.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DEFERRED))) {
                continue;
            }
            String dependencyType = site.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_TYPE);
            if (dependencyType == null || dependencyType.equals("UNKNOWN")) {
                partial = true;
                diagnostics.add(diagnostic("주입 지점 선언 타입 확인 불가"));
                continue;
            }

            List<Fact> candidates = candidates(site, ownerBean, registrations);
            List<Fact> typeCandidates = candidates(site, ownerBean, registrations, false);
            List<Fact> observed = observedTargets(site, ownerBean, candidates);
            List<Fact> observedByType = observedTargets(site, ownerBean, typeCandidates);
            long siblingSites = sites.stream().filter(other -> ownerBean.subjectKey()
                            .equals(other.attributes().get("ownerSubjectKey")))
                    .filter(other -> dependencyType.equals(
                            other.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_TYPE)))
                    .filter(other -> qualifierKey(site).equals(qualifierKey(other))).count();
            long sameTypeSites = sites.stream().filter(other -> ownerBean.subjectKey()
                            .equals(other.attributes().get("ownerSubjectKey")))
                    .filter(other -> dependencyType.equals(
                            other.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_TYPE))).count();
            if (!observed.isEmpty() && siblingSites == 1
                    && (observed.size() == 1 || aggregateSite(site))) {
                for (Fact target : observed) {
                    relations.add(relation(context.serviceId(), site, target,
                            MapInBootConstants.FrameworkRelationKind.INJECTS, Confidence.CONFIRMED,
                            List.of(ownerBean, site, target)));
                }
                continue;
            }
            for (Fact candidate : candidates) {
                relations.add(relation(context.serviceId(), site, candidate,
                        MapInBootConstants.FrameworkRelationKind.CANDIDATE_TARGET,
                        Confidence.LIKELY, List.of(site, candidate)));
            }
            if (!observed.isEmpty() && siblingSites > 1) {
                partial = true;
                diagnostics.add(diagnostic("실제 Bean dependency를 단일 주입 지점에 배정할 근거 부족"));
            }
            if (hasQualifier(site) && observed.isEmpty() && !observedByType.isEmpty() && sameTypeSites == 1) {
                partial = true;
                diagnostics.add(diagnostic("Qualifier와 실제 Bean dependency 후보 불일치"));
            }
        }

        for (Fact proxy : proxies) {
            String ownerSubjectKey = proxy.attributes().get(MapInBootConstants.FactAttribute.SITE_KEY);
            if (ownerSubjectKey == null) ownerSubjectKey = proxy.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY);
            if (ownerSubjectKey == null || !applicationRegistration(factBySubject.get(ownerSubjectKey))) continue;
            String targetName = proxy.attributes().get(MapInBootConstants.FrameworkObjectAttribute.PROXY_TARGET_BEAN_NAME);
            if (targetName == null) {
                continue;
            }
            Fact target = findByActualName(registrations, owner(proxy), targetName, SCOPED_TARGET_ROLE);
            if (target == null) {
                partial = true;
                diagnostics.add(diagnostic("Scoped proxy 대상 BeanDefinition 부재"));
                continue;
            }
            relations.add(relation(context.serviceId(), proxy, target,
                    MapInBootConstants.FrameworkRelationKind.PROXY_EXPOSES, Confidence.CONFIRMED,
                    List.of(proxy, target)));
        }

        return new AnalysisResult(id(), relations, List.of(), partial ? AnalysisStatus.PARTIAL : AnalysisStatus.READY,
                diagnostics);
    }

    private boolean addNamedRelations(
            String serviceId,
            Fact source,
            List<Fact> registrations,
            String countKey,
            String valuePrefix,
            String relationKind,
            String evidenceKind,
            List<Relation> relations,
            List<AdapterDiagnostic> diagnostics) {
        boolean partial = false;
        for (String name : values(source.attributes(), countKey, valuePrefix)) {
            Fact target = resolve(registrations, source, name);
            if (target == null) {
                partial = true;
                diagnostics.add(diagnostic(evidenceKind + " 대상 Bean 등록 확인 불가: "
                        + name(source) + " -> " + name));
                continue;
            }
            relations.add(relation(serviceId, source, target, relationKind, Confidence.CONFIRMED,
                    List.of(source, target)));
        }
        return partial;
    }

    private List<Fact> candidates(Fact site, Fact ownerBean, List<Fact> registrations) {
        return candidates(site, ownerBean, registrations, true);
    }

    private List<Fact> candidates(Fact site, Fact ownerBean, List<Fact> registrations,
                                  boolean applyQualifiers) {
        String ownerKey = owner(ownerBean);
        List<String> validOwners = new ArrayList<>();
        validOwners.add(ownerKey);
        for (String parent : values(ownerBean.attributes(), MapInBootConstants.FrameworkObjectAttribute.PARENT_OWNER_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.PARENT_OWNER_PREFIX)) {
            validOwners.add(parent);
        }
        String dependencyType = site.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_TYPE);
        List<String> qualifiers = values(site.attributes(), MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_PREFIX);
        return registrations.stream()
                .filter(candidate -> validOwners.contains(owner(candidate)))
                .filter(candidate -> !FACTORY_ROLE.equals(role(candidate)))
                .filter(candidate -> !SCOPED_TARGET_ROLE.equals(role(candidate)))
                .filter(candidate -> Boolean.parseBoolean(candidate.attributes()
                        .get(MapInBootConstants.FrameworkObjectAttribute.AUTOWIRE_CANDIDATE)))
                .filter(candidate -> assignable(candidate, dependencyType))
                .filter(candidate -> !applyQualifiers || qualifiers.isEmpty()
                        || qualifiers.stream().anyMatch(value -> named(candidate, value)))
                .sorted(Comparator.comparing(Fact::subjectKey)).toList();
    }

    private List<Fact> observedTargets(Fact site, Fact ownerBean, List<Fact> candidates) {
        Set<String> dependencyNames = new TreeSet<>(values(ownerBean.attributes(),
                MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_PREFIX));
        return candidates.stream().filter(candidate -> dependencyNames.contains(actualName(candidate))
                        || dependencyNames.contains(name(candidate))
                        || values(candidate.attributes(), MapInBootConstants.FrameworkObjectAttribute.ALIAS_COUNT,
                                MapInBootConstants.FrameworkObjectAttribute.ALIAS_PREFIX).stream()
                                .anyMatch(dependencyNames::contains))
                .toList();
    }

    private boolean assignable(Fact candidate, String dependencyType) {
        if (dependencyType.equals(candidate.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE))
                || dependencyType.equals(candidate.attributes().get(MapInBootConstants.FrameworkObjectAttribute.EXPOSED_TYPE))) {
            return true;
        }
        return values(candidate.attributes(), MapInBootConstants.FrameworkObjectAttribute.TYPE_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.TYPE_PREFIX).contains(dependencyType);
    }

    private boolean applicationRegistration(Fact fact) {
        String kind = fact == null ? null : fact.attributes().get(
                MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND);
        return kind == null || "APPLICATION".equals(kind);
    }

    private boolean named(Fact candidate, String value) {
        return value.equals(name(candidate)) || value.equals(actualName(candidate))
                || values(candidate.attributes(), MapInBootConstants.FrameworkObjectAttribute.ALIAS_COUNT,
                        MapInBootConstants.FrameworkObjectAttribute.ALIAS_PREFIX).contains(value);
    }

    private Fact find(List<Fact> registrations, String ownerKey, String beanName, String role) {
        return registrations.stream().filter(candidate -> owner(candidate).equals(ownerKey))
                .filter(candidate -> name(candidate).equals(beanName))
                .filter(candidate -> role.equals(role(candidate))).findFirst().orElse(null);
    }

    private Fact findByActualName(List<Fact> registrations, String ownerKey, String beanName, String role) {
        return registrations.stream().filter(candidate -> owner(candidate).equals(ownerKey))
                .filter(candidate -> beanName.equals(actualName(candidate)))
                .filter(candidate -> role.equals(role(candidate))).findFirst().orElse(null);
    }

    private Fact resolve(List<Fact> registrations, Fact source, String requestedName) {
        List<String> owners = new ArrayList<>();
        owners.add(owner(source));
        owners.addAll(values(source.attributes(), MapInBootConstants.FrameworkObjectAttribute.PARENT_OWNER_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.PARENT_OWNER_PREFIX));
        for (String ownerKey : owners) {
            List<Fact> matches = registrations.stream().filter(candidate -> owner(candidate).equals(ownerKey))
                    .filter(candidate -> requestedName.equals(actualName(candidate))
                            || requestedName.equals(name(candidate))
                            || values(candidate.attributes(), MapInBootConstants.FrameworkObjectAttribute.ALIAS_COUNT,
                                    MapInBootConstants.FrameworkObjectAttribute.ALIAS_PREFIX).contains(requestedName))
                    .toList();
            Fact product = matches.stream().filter(candidate -> PRODUCT_ROLE.equals(role(candidate))).findFirst().orElse(null);
            if (product != null) {
                return product;
            }
            if (!matches.isEmpty()) {
                return matches.get(0);
            }
        }
        return null;
    }

    private Relation relation(
            String serviceId,
            Fact source,
            Fact target,
            String relationKind,
            Confidence requestedConfidence,
            List<Fact> evidenceFacts) {
        Confidence confidence = requestedConfidence;
        if (requestedConfidence == Confidence.CONFIRMED
                && (unknownOwner(source) || unknownOwner(target))) {
            confidence = Confidence.LIKELY;
        }
        Map<String, String> attributes = Map.of(MapInBootConstants.RelationAttribute.RELATION_KIND, relationKind);
        String id = idGenerator.structuralKey("framework-bean-relation", serviceId, relationKind,
                source.subjectKey(), target.subjectKey());
        List<String> evidenceIds = evidenceFacts.stream().flatMap(fact -> fact.evidenceIds().stream()).distinct().sorted().toList();
        return new Relation(id, source.subjectKey(), target.subjectKey(), EdgeType.FRAMEWORK_RELATION,
                attributes, confidence, evidenceIds);
    }

    private List<String> values(Map<String, String> attributes, String countKey, String prefix) {
        int count;
        try {
            count = Integer.parseInt(attributes.getOrDefault(countKey, "0"));
        } catch (NumberFormatException exception) {
            return List.of();
        }
        List<String> values = new ArrayList<>(count);
        for (int index = 0; index < count; index++) {
            String value = attributes.get(prefix + index);
            if (value != null) {
                values.add(value);
            }
        }
        return List.copyOf(values);
    }

    private String owner(Fact fact) {
        return fact.attributes().getOrDefault(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, "UNKNOWN");
    }

    private String name(Fact fact) {
        return fact.attributes().getOrDefault(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME, "");
    }

    private String actualName(Fact fact) {
        return fact.attributes().getOrDefault(MapInBootConstants.FrameworkObjectAttribute.ACTUAL_REGISTRATION_NAME, "");
    }

    private String role(Fact fact) {
        return fact.attributes().getOrDefault(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE, "");
    }

    private String qualifierKey(Fact fact) {
        return String.join("\n", values(fact.attributes(),
                MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_PREFIX));
    }

    private boolean hasQualifier(Fact fact) {
        return !values(fact.attributes(), MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_PREFIX).isEmpty();
    }

    private boolean aggregateSite(Fact fact) {
        String genericType = fact.attributes().getOrDefault(
                MapInBootConstants.FrameworkObjectAttribute.GENERIC_TYPE, "");
        return genericType.endsWith("[]") || genericType.startsWith("java.util.Collection<")
                || genericType.startsWith("java.util.List<") || genericType.startsWith("java.util.Set<");
    }

    private boolean unknownOwner(Fact fact) {
        return "UNKNOWN".equals(fact.attributes().get(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE));
    }

    private AdapterDiagnostic diagnostic(String summary) {
        return new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, summary);
    }
}
