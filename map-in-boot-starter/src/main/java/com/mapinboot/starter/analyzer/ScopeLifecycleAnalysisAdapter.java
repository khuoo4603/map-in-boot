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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

// Spring Bean 및 JSP Scope·생명주기 선언 관계 분석
public class ScopeLifecycleAnalysisAdapter extends AbstractAnalysisAdapter {
    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public ScopeLifecycleAnalysisAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_SCOPE_LIFECYCLE, "객체 Scope 및 생명주기 선언 분석", Set.of());
    }

    @Override
    public AnalysisResult analyze(AnalysisContext context) {
        if (context == null || context.collectionReport() == null || context.serviceId() == null
                || context.serviceId().isBlank()) {
            return result(List.of(), List.of(diagnostic("Scope 및 생명주기 분석 문맥 부재")), AnalysisStatus.UNKNOWN);
        }

        List<Fact> facts = context.collectionReport().facts().stream()
                .filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type()))
                .sorted(Comparator.comparing(Fact::subjectKey)).toList();
        Map<String, Fact> factBySubject = new TreeMap<>();
        facts.forEach(fact -> factBySubject.put(fact.subjectKey(), fact));
        List<Fact> beanRegistrations = byKind(facts, MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION);
        List<Fact> jspPages = byKind(facts, MapInBootConstants.FrameworkObjectKind.JSP_PAGE);
        List<Fact> declarations = facts.stream().filter(fact ->
                Set.of(MapInBootConstants.FrameworkObjectKind.SCOPE_DECLARATION,
                        MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION)
                        .contains(fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();

        List<Relation> relations = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        boolean partial = false;
        if (beanRegistrations.stream().anyMatch(this::applicationRegistration)
                || declarations.stream().anyMatch(this::springLifecycle)) {
            partial |= incomplete(context, MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION, diagnostics);
        }
        if (!jspPages.isEmpty() || declarations.stream().anyMatch(this::jspScope)) {
            partial |= incomplete(context, MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING, diagnostics);
        }

        for (Fact declaration : declarations) {
            String kind = declaration.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND);
            if (MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION.equals(kind)) {
                if (!springLifecycle(declaration)) continue;
                Fact owner = factBySubject.get(declaration.attributes().get(
                        MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY));
                if (owner == null) {
                    partial = true;
                    diagnostics.add(diagnostic("Spring 생명주기 선언 소유 Bean Fact 부재"));
                    continue;
                }
                if (!applicationRegistration(owner)) continue;
                relations.add(relation(context.serviceId(), owner, declaration,
                        MapInBootConstants.FrameworkRelationKind.DECLARES_LIFECYCLE,
                        confidence(owner, declaration), Map.of("declarationState", "DECLARED_ONLY"),
                        List.of(owner, declaration)));
                continue;
            }
            if (!jspScope(declaration)) continue;
            Fact owner = factBySubject.get(declaration.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY));
            if (owner == null || !jspPages.contains(owner)) {
                partial = true;
                diagnostics.add(diagnostic("JSP Scope 선언 소유 JSP_PAGE Fact 부재"));
                continue;
            }
            Map<String, String> attributes = new TreeMap<>();
            attributes.put("ownershipKind", "JSP_USE_BEAN_SCOPE_DECLARATION");
            copyIfPresent(declaration, attributes, MapInBootConstants.FrameworkObjectAttribute.SCOPE_DOMAIN);
            copyIfPresent(declaration, attributes, MapInBootConstants.FrameworkObjectAttribute.SCOPE);
            relations.add(relation(context.serviceId(), owner, declaration,
                    MapInBootConstants.FrameworkRelationKind.OWNS, confidence(owner, declaration), attributes,
                    List.of(owner, declaration)));
        }

        partial |= addJspReferences(context.serviceId(), jspPages, false, relations, diagnostics);
        partial |= addJspReferences(context.serviceId(), jspPages, true, relations, diagnostics);
        return result(relations, diagnostics, partial ? AnalysisStatus.PARTIAL : AnalysisStatus.READY);
    }

    private boolean addJspReferences(String serviceId, List<Fact> jspPages, boolean forward,
                                     List<Relation> relations, List<AdapterDiagnostic> diagnostics) {
        String countAttribute = forward ? MapInBootConstants.FrameworkObjectAttribute.JSP_FORWARD_COUNT
                : MapInBootConstants.FrameworkObjectAttribute.JSP_INCLUDE_COUNT;
        String prefixAttribute = forward ? MapInBootConstants.FrameworkObjectAttribute.JSP_FORWARD_PREFIX
                : MapInBootConstants.FrameworkObjectAttribute.JSP_INCLUDE_PREFIX;
        String relationKind = forward ? MapInBootConstants.FrameworkRelationKind.FORWARDS_TO
                : MapInBootConstants.FrameworkRelationKind.INCLUDES;
        Map<ReferenceKey, ReferenceDraft> referenceDrafts = new LinkedHashMap<>();
        boolean partial = false;
        for (Fact source : jspPages) {
            String rawCount = source.attributes().get(countAttribute);
            if (rawCount == null) continue;
            int count;
            try {
                count = Integer.parseInt(rawCount);
                if (count < 0 || count > 256) throw new NumberFormatException();
            } catch (NumberFormatException exception) {
                partial = true;
                diagnostics.add(diagnostic("JSP 참조 메타데이터 수 형식 오류"));
                continue;
            }
            for (int index = 0; index < count; index++) {
                String prefix = prefixAttribute + index + ".";
                String status = source.attributes().get(prefix + "status");
                String targetPath = source.attributes().get(prefix + "path");
                if ("DYNAMIC_OR_UNRESOLVED".equals(status)) continue;
                if (!"LITERAL".equals(status) || targetPath == null || "UNKNOWN".equals(targetPath)) {
                    partial = true;
                    diagnostics.add(diagnostic("JSP 참조 경로의 안전한 상수 메타데이터 부재"));
                    continue;
                }
                List<Fact> targets = jspPages.stream().filter(target ->
                        sameOwner(source, target)
                                && targetPath.equals(target.attributes().get(
                                        MapInBootConstants.FrameworkObjectAttribute.RESOURCE_PATH)))
                        .toList();
                if (targets.isEmpty()) {
                    partial = true;
                    diagnostics.add(diagnostic("JSP 참조 대상 JSP_PAGE Fact 부재"));
                    continue;
                }
                for (Fact target : targets) {
                    ReferenceKey key = new ReferenceKey(source.subjectKey(), target.subjectKey(), relationKind);
                    ReferenceDraft draft = referenceDrafts.computeIfAbsent(key,
                            ignored -> new ReferenceDraft(source, target, relationKind, targetPath));
                    String referenceKind = source.attributes().get(prefix + "kind");
                    draft.kinds().add(referenceKind == null || referenceKind.isBlank() ? "UNKNOWN" : referenceKind);
                }
            }
        }
        for (ReferenceDraft draft : referenceDrafts.values()) {
            Map<String, String> attributes = new TreeMap<>();
            attributes.put("referenceKinds", String.join(",", draft.kinds()));
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH, draft.targetPath());
            relations.add(relation(serviceId, draft.source(), draft.target(), draft.relationKind(),
                    confidence(draft.source(), draft.target()), attributes, List.of(draft.source(), draft.target())));
        }
        return partial;
    }

    private boolean incomplete(AnalysisContext context, String adapterId, List<AdapterDiagnostic> diagnostics) {
        AnalysisStatus status = context.collectionReport().statusByAdapter().get(adapterId);
        if (status != AnalysisStatus.PARTIAL && status != AnalysisStatus.UNKNOWN) return false;
        diagnostics.add(diagnostic("Scope 및 생명주기 입력 일부 미확인: " + adapterId));
        return true;
    }

    private boolean springLifecycle(Fact fact) {
        return MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION.equals(
                fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                && "SPRING_BEAN_LIFECYCLE".equals(fact.attributes().get(
                        MapInBootConstants.FrameworkObjectAttribute.SITE_KIND));
    }

    private boolean applicationRegistration(Fact fact) {
        String kind = fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND);
        return kind == null || "APPLICATION".equals(kind);
    }

    private boolean jspScope(Fact fact) {
        return MapInBootConstants.FrameworkObjectKind.SCOPE_DECLARATION.equals(
                fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                && "JSP_USE_BEAN".equals(fact.attributes().get(
                        MapInBootConstants.FrameworkObjectAttribute.SITE_KIND));
    }

    private List<Fact> byKind(List<Fact> facts, String kind) {
        return facts.stream().filter(fact -> kind.equals(
                fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
    }

    private boolean sameOwner(Fact source, Fact target) {
        String sourceOwner = source.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID);
        return sourceOwner != null && !sourceOwner.isBlank() && Objects.equals(sourceOwner,
                target.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID));
    }

    private Confidence confidence(Fact source, Fact target) {
        return !"CONFIRMED".equals(source.attributes().get(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE))
                || !"CONFIRMED".equals(target.attributes().get(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE))
                ? Confidence.UNKNOWN : Confidence.CONFIRMED;
    }

    private void copyIfPresent(Fact source, Map<String, String> target, String key) {
        String value = source.attributes().get(key);
        if (value != null) target.put(key, value);
    }

    private Relation relation(String serviceId, Fact source, Fact target, String kind, Confidence confidence,
                              Map<String, String> attributes, List<Fact> evidenceFacts) {
        Map<String, String> values = new TreeMap<>(attributes);
        values.put(MapInBootConstants.RelationAttribute.RELATION_KIND, kind);
        TreeSet<String> evidenceIds = new TreeSet<>();
        evidenceFacts.forEach(fact -> evidenceIds.addAll(fact.evidenceIds()));
        String discriminator = String.join("|",
                values.getOrDefault("ownershipKind", ""), values.getOrDefault("declarationState", ""),
                values.getOrDefault("referenceKinds", ""),
                values.getOrDefault(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH, ""));
        String id = idGenerator.structuralKey("scope-lifecycle-relation", serviceId,
                source.subjectKey(), target.subjectKey(), kind, discriminator);
        return new Relation(id, source.subjectKey(), target.subjectKey(), EdgeType.FRAMEWORK_RELATION,
                values, confidence, List.copyOf(evidenceIds));
    }

    private AdapterDiagnostic diagnostic(String message) {
        return new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, message);
    }

    private AnalysisResult result(List<Relation> relations, List<AdapterDiagnostic> diagnostics,
                                  AnalysisStatus status) {
        return new AnalysisResult(id(), relations, List.of(), status, diagnostics);
    }

    private record ReferenceKey(String source, String target, String relationKind) {
    }

    private record ReferenceDraft(Fact source, Fact target, String relationKind, String targetPath,
                                  TreeSet<String> kinds) {
        private ReferenceDraft(Fact source, Fact target, String relationKind, String targetPath) {
            this(source, target, relationKind, targetPath, new TreeSet<>());
        }
    }
}
