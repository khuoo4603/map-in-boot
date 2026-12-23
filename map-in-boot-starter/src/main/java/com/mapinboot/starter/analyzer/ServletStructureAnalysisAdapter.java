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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

// Servlet Container 소유권 및 코드 지원 경계 관계 분석
public class ServletStructureAnalysisAdapter extends AbstractAnalysisAdapter {
    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public ServletStructureAnalysisAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_SERVLET_STRUCTURE, "Servlet Container 구조 및 경계 분석",
                Set.of(MapInBootConstants.FactType.FRAMEWORK_OBJECT));
    }

    @Override
    public AnalysisResult analyze(AnalysisContext context) {
        if (context == null || context.collectionReport() == null || context.serviceId() == null
                || context.serviceId().isBlank()) {
            return result(List.of(), List.of(diagnostic("Servlet 구조 분석 문맥 부재")), AnalysisStatus.UNKNOWN);
        }
        List<Fact> facts = context.collectionReport().facts().stream()
                .filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type()))
                .sorted(Comparator.comparing(Fact::subjectKey)).toList();
        Map<String, Fact> factBySubject = new TreeMap<>();
        facts.forEach(fact -> factBySubject.put(fact.subjectKey(), fact));
        List<Fact> contexts = byKind(facts, MapInBootConstants.FrameworkObjectKind.SERVLET_CONTEXT);
        List<Fact> registrations = facts.stream().filter(fact -> registrationKind(fact)).toList();
        List<Fact> webObjectRegistrations = facts.stream()
                .filter(fact -> MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(
                        fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                        || MapInBootConstants.FrameworkObjectKind.SERVLET_REGISTRATION.equals(
                                fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                        || MapInBootConstants.FrameworkObjectKind.FILTER_REGISTRATION.equals(
                                fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                .toList();
        List<Fact> webCalls = byKind(facts, MapInBootConstants.FrameworkObjectKind.WEB_API_USAGE);
        List<Relation> relations = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        boolean partial = incomplete(context, diagnostics);

        for (Fact registration : registrations) {
            String ownerKey = registration.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY);
            Fact owner = factBySubject.get(ownerKey);
            if (owner == null || !contexts.contains(owner)) {
                partial = true;
                diagnostics.add(diagnostic("Servlet 등록의 ServletContext 소유 근거 부재"));
                continue;
            }
            relations.add(relation(context.serviceId(), owner, registration,
                    MapInBootConstants.FrameworkRelationKind.OWNS, ownerConfidence(owner, registration),
                    Map.of("ownershipKind", "SERVLET_CONTAINER_REGISTRATION"), List.of(owner, registration)));
        }

        List<Fact> servlets = byKind(facts, MapInBootConstants.FrameworkObjectKind.SERVLET_REGISTRATION);
        List<Fact> filters = byKind(facts, MapInBootConstants.FrameworkObjectKind.FILTER_REGISTRATION);
        for (Fact filter : filters) {
            String count = filter.attributes().get(MapInBootConstants.FrameworkObjectAttribute.MAPPING_COUNT);
            if (count == null || "UNKNOWN".equals(count)) {
                partial = true;
                diagnostics.add(diagnostic("Filter mapping 범위 미확인"));
                continue;
            }
            int size = count(count);
            if (size < 0) {
                partial = true;
                diagnostics.add(diagnostic("Filter mapping 수 형식 오류"));
                continue;
            }
            for (int index = 0; index < size; index++) {
                String kind = filter.attributes().get(
                        MapInBootConstants.FrameworkObjectAttribute.MAPPING_KIND_PREFIX + index);
                String name = filter.attributes().get(
                        MapInBootConstants.FrameworkObjectAttribute.MAPPING_PREFIX + index);
                if (!"SERVLET_NAME".equals(kind)) continue;
                Fact servlet = findServlet(servlets, filter, name);
                if (servlet == null) {
                    partial = true;
                    diagnostics.add(diagnostic("Servlet-name Filter mapping 대상 미확인"));
                    continue;
                }
                Map<String, String> attributes = new TreeMap<>();
                attributes.put("mappingKind", "SERVLET_NAME");
                attributes.put("mapping", name);
                copyIfPresent(filter, attributes, MapInBootConstants.FrameworkObjectAttribute.DISPATCHER_TYPES);
                copyIfPresent(filter, attributes, MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER);
                copyIfPresent(filter, attributes, MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER_SOURCE);
                copyIfPresent(filter, attributes, MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER_KIND);
                relations.add(relation(context.serviceId(), filter, servlet,
                        MapInBootConstants.FrameworkRelationKind.FILTERS,
                        ownerConfidence(filter, servlet), attributes, List.of(filter, servlet)));
            }
        }

        for (Fact declaration : byKind(facts, MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION)) {
            if (!"SERVLET_LISTENER_DECLARATION".equals(declaration.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND))) continue;
            String ownerKey = declaration.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY);
            Fact owner = factBySubject.get(ownerKey);
            if (owner == null) {
                partial = true;
                diagnostics.add(diagnostic("Listener 선언 소유 ServletContext 부재"));
                continue;
            }
            relations.add(relation(context.serviceId(), owner, declaration,
                    MapInBootConstants.FrameworkRelationKind.DECLARES_LIFECYCLE,
                    ownerConfidence(owner, declaration), Map.of("registrationState", "DECLARED_ONLY"),
                    List.of(owner, declaration)));
        }

        for (Fact webCall : webCalls) {
            String operation = webCall.attributes().get(MapInBootConstants.FactAttribute.OPERATION);
            String relationKind = relationKind(operation);
            if (relationKind == null) continue;
            String declaringClass = webCall.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DECLARING_CLASS);
            List<Fact> owners = webObjectRegistrations.stream()
                    .filter(bean -> declaringClass != null && declaringClass.equals(
                            bean.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE)))
                    .toList();
            if (owners.isEmpty()) {
                partial = true;
                diagnostics.add(diagnostic("Servlet API 호출의 등록 Bean 소유 근거 부재"));
                continue;
            }
            Map<String, String> attributes = new TreeMap<>();
            attributes.put(MapInBootConstants.FactAttribute.OPERATION, operation);
            copyIfPresent(webCall, attributes, MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_SCOPE);
            copyIfPresent(webCall, attributes, MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME);
            copyIfPresent(webCall, attributes, MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH);
            copyIfPresent(webCall, attributes, MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.CALL_CONFIDENCE, "CODE_SUPPORTED_POSSIBILITY");
            for (Fact owner : owners) {
                relations.add(relation(context.serviceId(), owner, webCall, relationKind,
                        Confidence.CONFIRMED, attributes, List.of(owner, webCall)));
            }
        }

        return result(relations, diagnostics, partial ? AnalysisStatus.PARTIAL : AnalysisStatus.READY);
    }

    private boolean incomplete(AnalysisContext context, List<AdapterDiagnostic> diagnostics) {
        boolean partial = false;
        for (String adapterId : List.of(MapInBootConstants.AdapterId.STARTER_SERVLET_REGISTRATION,
                MapInBootConstants.AdapterId.STARTER_SERVLET_FILTER,
                MapInBootConstants.AdapterId.STARTER_SERVLET_LISTENER,
                MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION)) {
            AnalysisStatus status = context.collectionReport().statusByAdapter().get(adapterId);
            if (status == AnalysisStatus.PARTIAL || status == AnalysisStatus.UNKNOWN) {
                partial = true;
                diagnostics.add(diagnostic("Servlet 구조 입력 일부 미확인: " + adapterId));
            }
        }
        return partial;
    }

    private List<Fact> byKind(List<Fact> facts, String kind) {
        return facts.stream().filter(fact -> kind.equals(
                fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
    }

    private boolean registrationKind(Fact fact) {
        String kind = fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND);
        return MapInBootConstants.FrameworkObjectKind.SERVLET_REGISTRATION.equals(kind)
                || MapInBootConstants.FrameworkObjectKind.FILTER_REGISTRATION.equals(kind)
                || MapInBootConstants.FrameworkObjectKind.LISTENER_REGISTRATION.equals(kind);
    }

    private Fact findServlet(List<Fact> servlets, Fact filter, String name) {
        if (name == null) return null;
        String ownerContextId = filter.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID);
        return servlets.stream().filter(servlet -> name.equals(servlet.attributes()
                        .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                .filter(servlet -> ownerContextId.equals(servlet.attributes()
                        .get(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID)))
                .findFirst().orElse(null);
    }

    private int count(String value) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException exception) {
            return -1;
        }
    }

    private String relationKind(String operation) {
        if (operation == null) return null;
        if (operation.startsWith("ATTRIBUTE_")) return MapInBootConstants.FrameworkRelationKind.USES_ATTRIBUTE;
        return switch (operation) {
            case "FORWARD_POSSIBLE" -> MapInBootConstants.FrameworkRelationKind.FORWARDS_TO;
            case "INCLUDE_POSSIBLE" -> MapInBootConstants.FrameworkRelationKind.INCLUDES;
            case "REDIRECT_POSSIBLE" -> MapInBootConstants.FrameworkRelationKind.REDIRECTS_TO;
            case "ERROR_DISPATCH_POSSIBLE" -> MapInBootConstants.FrameworkRelationKind.ERROR_DISPATCHES_TO;
            default -> null;
        };
    }

    private Confidence ownerConfidence(Fact source, Fact target) {
        if ("UNKNOWN".equals(source.attributes().get(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE))
                || "UNKNOWN".equals(target.attributes().get(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE))) {
            return Confidence.UNKNOWN;
        }
        return Confidence.CONFIRMED;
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
        String id = idGenerator.structuralKey("servlet-framework-relation", serviceId,
                source.subjectKey(), target.subjectKey(), kind,
                values.getOrDefault(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_SCOPE, "UNKNOWN"),
                values.getOrDefault(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME, "UNKNOWN"),
                values.getOrDefault(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH, "UNKNOWN"));
        return new Relation(id, source.subjectKey(), target.subjectKey(), EdgeType.FRAMEWORK_RELATION,
                values, confidence, List.copyOf(evidenceIds));
    }

    private AdapterDiagnostic diagnostic(String message) {
        return new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, message);
    }

    private AnalysisResult result(List<Relation> relations, List<AdapterDiagnostic> diagnostics, AnalysisStatus status) {
        return new AnalysisResult(id(), relations, List.of(), status, diagnostics);
    }
}
