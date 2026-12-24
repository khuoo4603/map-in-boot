package com.mapinboot.core.graph;

import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.graph.model.GraphEdge;
import com.mapinboot.core.graph.model.GraphNode;
import com.mapinboot.core.graph.model.SecurityGraph;
import com.mapinboot.core.common.status.Confidence;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

// Fact·Relation 기반 SecurityGraph 조립
public class GraphBuilder {
    private static final Set<String> IDENTITY_ATTRIBUTES = Set.of(
            MapInBootConstants.RelationAttribute.FLOW_KIND, MapInBootConstants.RelationAttribute.SECURITY_KIND,
            MapInBootConstants.FactAttribute.POLICY_SOURCE, MapInBootConstants.FactAttribute.STATE_ACTION);
    private static final Set<String> MATCHER_IDENTITY_ATTRIBUTES = Set.of(
            MapInBootConstants.FactAttribute.MATCHER_TYPE, MapInBootConstants.FactAttribute.MATCHER_CONDITION,
            MapInBootConstants.FactAttribute.CHAIN_KEY, MapInBootConstants.FactAttribute.CHAIN_ORDER);
    private static final Set<String> FILTER_IDENTITY_ATTRIBUTES = Set.of(
            MapInBootConstants.FactAttribute.FILTER_CLASS, MapInBootConstants.FactAttribute.REGISTRATION_KIND,
            MapInBootConstants.FactAttribute.FILTER_ORDER);
    private static final Map<String, List<String>> REQUIRED_FACT_ATTRIBUTES = Map.ofEntries(
            Map.entry(MapInBootConstants.FactType.ENDPOINT_MAPPING, List.of(
                    MapInBootConstants.FactAttribute.HTTP_METHOD, MapInBootConstants.FactAttribute.PATH,
                    MapInBootConstants.FactAttribute.HANDLER)),
            Map.entry(MapInBootConstants.FactType.SERVLET_REGISTRATION, List.of(
                    MapInBootConstants.FactAttribute.SERVLET_NAME, MapInBootConstants.FactAttribute.URL_PATTERN)),
            Map.entry(MapInBootConstants.FactType.FILTER_REGISTRATION, List.of(
                    MapInBootConstants.FactAttribute.FILTER_CLASS, MapInBootConstants.FactAttribute.REGISTRATION_KIND)),
            Map.entry(MapInBootConstants.FactType.SECURITY_CHAIN, List.of(
                    MapInBootConstants.FactAttribute.CHAIN_KEY, MapInBootConstants.FactAttribute.MATCHER_TYPE)),
            Map.entry(MapInBootConstants.FactType.URL_AUTHORIZATION, List.of(
                    MapInBootConstants.FactAttribute.CHAIN_KEY, MapInBootConstants.FactAttribute.POLICY_KIND)),
            Map.entry(MapInBootConstants.FactType.METHOD_AUTHORIZATION, List.of(
                    MapInBootConstants.FactAttribute.HANDLER, MapInBootConstants.FactAttribute.DECLARATION_KIND)),
            Map.entry(MapInBootConstants.FactType.JWT_USAGE, List.of(
                    MapInBootConstants.FactAttribute.OPERATION, MapInBootConstants.FactAttribute.CODE_LOCATION)),
            Map.entry(MapInBootConstants.FactType.SESSION_USAGE, List.of(
                    MapInBootConstants.FactAttribute.OPERATION, MapInBootConstants.FactAttribute.CODE_LOCATION)),
            Map.entry(MapInBootConstants.FactType.HEADER_USAGE, List.of(
                    MapInBootConstants.FactAttribute.HEADER_NAME, MapInBootConstants.FactAttribute.CODE_LOCATION)),
            Map.entry(MapInBootConstants.FactType.PRINCIPAL_USAGE, List.of(
                    MapInBootConstants.FactAttribute.PRINCIPAL_TYPE, MapInBootConstants.FactAttribute.CODE_LOCATION)),
            Map.entry(MapInBootConstants.FactType.AUTHORITY_MAPPING, List.of(
                    MapInBootConstants.FactAttribute.CODE_LOCATION, MapInBootConstants.FactAttribute.MAPPING_KIND)),
            Map.entry(MapInBootConstants.FactType.OBJECT_AUTHORIZATION, List.of(
                    MapInBootConstants.FactAttribute.CODE_LOCATION, MapInBootConstants.FactAttribute.CHECK_KIND)),
            Map.entry(MapInBootConstants.FactType.OBJECT_AUTHORIZATION_REQUIREMENT, List.of(
                    MapInBootConstants.FactAttribute.HANDLER, MapInBootConstants.FactAttribute.DECLARING_METHOD,
                    MapInBootConstants.FactAttribute.REQUIREMENT_KIND, MapInBootConstants.FactAttribute.RESOURCE_TYPE, MapInBootConstants.FactAttribute.PRINCIPAL_SOURCE)),
            Map.entry(MapInBootConstants.FactType.OBJECT_ACCESS_PATH, List.of(
                    MapInBootConstants.FactAttribute.HANDLER, MapInBootConstants.FactAttribute.CODE_LOCATION,
                    MapInBootConstants.FactAttribute.RESOURCE_TYPE, MapInBootConstants.FactAttribute.REQUIREMENT_KEY,
                    MapInBootConstants.FactAttribute.PATH_OUTCOME, MapInBootConstants.FactAttribute.COVERAGE,
                    MapInBootConstants.FactAttribute.PRINCIPAL_SOURCE)),
            Map.entry(MapInBootConstants.FactType.BUSINESS_SECURITY_STATE, List.of(
                    MapInBootConstants.FactAttribute.STATE_NAME, MapInBootConstants.FactAttribute.STATE_ACTION,
                    MapInBootConstants.FactAttribute.DECLARING_METHOD)),
            Map.entry(MapInBootConstants.FactType.BUSINESS_STATE_EVALUATION, List.of(
                    MapInBootConstants.FactAttribute.HANDLER, MapInBootConstants.FactAttribute.REQUIREMENT_KEY,
                    MapInBootConstants.FactAttribute.STATE_NAME, MapInBootConstants.FactAttribute.CLAIM_NAME,
                    MapInBootConstants.FactAttribute.CODE_LOCATION, MapInBootConstants.FactAttribute.PATH_OUTCOME,
                    MapInBootConstants.FactAttribute.COVERAGE, "evaluationScope")),
            Map.entry(MapInBootConstants.FactType.FRAMEWORK_OBJECT, List.of(
                    MapInBootConstants.FactAttribute.OBJECT_KIND)));

    private final StableIdGenerator idGenerator = new StableIdGenerator();

    // 수집·분석 결과의 Fact·Relation을 참조 무결성을 갖춘 Graph로 변환
    public SecurityGraph build(String serviceId, AnalysisReport report) {
        if (isBlank(serviceId)) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "서비스 식별자 누락");
        }
        if (report == null || report.collectionReport() == null) {
            invalidGraph("분석 결과 누락");
        }

        Map<String, Evidence> evidenceById = evidenceById(report.evidence());
        Map<String, GraphNode> nodesById = new LinkedHashMap<>();
        Map<String, Set<String>> nodeIdsByStructuralKey = new HashMap<>();
        Set<String> relatedSubjects = new TreeSet<>();
        for (Relation relation : report.relations()) {
            if (relation != null) {
                if (relation.sourceKey() != null) relatedSubjects.add(relation.sourceKey());
                if (relation.targetKey() != null) relatedSubjects.add(relation.targetKey());
            }
        }
        for (Fact fact : report.collectionReport().facts()) {
            if (includeFrameworkFact(fact, relatedSubjects)) {
                addFact(serviceId, fact, evidenceById, nodesById, nodeIdsByStructuralKey);
            }
        }

        Map<String, GraphEdge> edgesById = new LinkedHashMap<>();
        for (Relation relation : report.relations()) {
            addRelation(relation, evidenceById, nodesById, nodeIdsByStructuralKey, edgesById);
        }
        for (Fact fact : report.collectionReport().facts()) {
            if (fact != null && MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())) {
                String handler = fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
                String endpointId = resolvedNodeId(fact.subjectKey(), nodeIdsByStructuralKey);
                String handlerId = resolvedNodeId(handler, nodeIdsByStructuralKey);
                boolean explicitMapping = edgesById.values().stream().anyMatch(edge ->
                        edge.type() == EdgeType.FLOWS_TO && endpointId.equals(edge.sourceId())
                                && handlerId.equals(edge.targetId()));
                if (explicitMapping) continue;
                addRelation(new Relation("endpoint-handler|" + fact.id(), fact.subjectKey(), handler,
                                EdgeType.FLOWS_TO,
                                Map.of(MapInBootConstants.RelationAttribute.FLOW_KIND,
                                        MapInBootConstants.RelationFlowKind.HANDLER), Confidence.CONFIRMED,
                                fact.evidenceIds()), evidenceById, nodesById, nodeIdsByStructuralKey, edgesById);
            }
        }
        return new SecurityGraph(sorted(nodesById.values(), GraphNode::id), sorted(edgesById.values(), GraphEdge::id));
    }

    private boolean includeFrameworkFact(Fact fact, Set<String> relatedSubjects) {
        if (fact == null || !MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type())) return true;
        String kind = fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND);
        if (MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(kind)) {
            String infrastructure = fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND);
            boolean internalInfrastructure = "FRAMEWORK".equals(infrastructure)
                    || "SDK".equals(infrastructure) || "PLATFORM".equals(infrastructure);
            return !internalInfrastructure || relatedSubjects.contains(fact.subjectKey());
        }
        if (MapInBootConstants.FrameworkObjectKind.INJECTION_SITE.equals(kind)) {
            return relatedSubjects.contains(fact.subjectKey());
        }
        if (MapInBootConstants.FrameworkObjectKind.PROXY_EXPOSURE.equals(kind)) {
            return relatedSubjects.contains(fact.subjectKey());
        }
        if (MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION.equals(kind)
                && "SPRING_BEAN_LIFECYCLE".equals(fact.attributes()
                        .get(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND))) {
            return relatedSubjects.contains(fact.subjectKey());
        }
        return true;
    }

    // Fact.type별 NodeType 변환 및 필수 구조 정보 검증
    private void addFact(String serviceId, Fact fact, Map<String, Evidence> evidenceById,
                         Map<String, GraphNode> nodesById, Map<String, Set<String>> nodeIdsByStructuralKey) {
        validateFact(fact);
        validateEvidenceIds(fact.evidenceIds(), evidenceById);
        switch (fact.type()) {
            case MapInBootConstants.FactType.ENDPOINT_MAPPING -> {
                addNode(serviceId, NodeType.ENDPOINT, fact.subjectKey(), fact.subjectKey(), fact.attributes(), fact.evidenceIds(),
                        nodesById, nodeIdsByStructuralKey);
                String handler = fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
                // Endpoint와 Handler의 독립 구조 표현
                addNode(serviceId, NodeType.HANDLER, handler, handler, Map.of(MapInBootConstants.FactAttribute.HANDLER, handler), fact.evidenceIds(),
                        nodesById, nodeIdsByStructuralKey);
            }
            case MapInBootConstants.FactType.SERVLET_REGISTRATION -> addNode(serviceId, NodeType.SERVLET, fact.subjectKey(), fact.subjectKey(), fact.attributes(), fact.evidenceIds(), nodesById, nodeIdsByStructuralKey);
            case MapInBootConstants.FactType.FILTER_REGISTRATION -> addNode(serviceId, NodeType.FILTER, fact.subjectKey(), fact.subjectKey(), fact.attributes(), fact.evidenceIds(), nodesById, nodeIdsByStructuralKey);
            case MapInBootConstants.FactType.SECURITY_CHAIN -> addNode(serviceId, NodeType.SECURITY_CHAIN, fact.subjectKey(), fact.subjectKey(), fact.attributes(), fact.evidenceIds(), nodesById, nodeIdsByStructuralKey);
            case MapInBootConstants.FactType.URL_AUTHORIZATION, MapInBootConstants.FactType.METHOD_AUTHORIZATION, MapInBootConstants.FactType.OBJECT_AUTHORIZATION -> addNode(serviceId, NodeType.AUTHORIZATION, fact.subjectKey(), fact.subjectKey(), fact.attributes(), fact.evidenceIds(), nodesById, nodeIdsByStructuralKey);
            case MapInBootConstants.FactType.OBJECT_AUTHORIZATION_REQUIREMENT, MapInBootConstants.FactType.OBJECT_ACCESS_PATH -> addNode(
                    serviceId, NodeType.AUTHORIZATION, fact.subjectKey(), fact.subjectKey(),
                    withFactType(fact), fact.evidenceIds(), nodesById, nodeIdsByStructuralKey);
            case MapInBootConstants.FactType.JWT_USAGE, MapInBootConstants.FactType.SESSION_USAGE, MapInBootConstants.FactType.HEADER_USAGE, MapInBootConstants.FactType.PRINCIPAL_USAGE, MapInBootConstants.FactType.AUTHORITY_MAPPING -> addNode(serviceId, NodeType.SECURITY_DATA, fact.subjectKey(), fact.subjectKey(), fact.attributes(), fact.evidenceIds(), nodesById, nodeIdsByStructuralKey);
            case MapInBootConstants.FactType.BUSINESS_SECURITY_STATE -> addNode(serviceId, NodeType.BUSINESS_SECURITY_STATE, fact.subjectKey(), fact.subjectKey(), fact.attributes(), fact.evidenceIds(), nodesById, nodeIdsByStructuralKey);
            case MapInBootConstants.FactType.BUSINESS_STATE_EVALUATION -> addNode(
                    serviceId, NodeType.BUSINESS_SECURITY_STATE, fact.subjectKey(), fact.subjectKey(),
                    withFactType(fact), fact.evidenceIds(), nodesById, nodeIdsByStructuralKey);
            case MapInBootConstants.FactType.FRAMEWORK_OBJECT -> addNode(
                    serviceId, NodeType.FRAMEWORK_OBJECT, fact.subjectKey(),
                    fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND), fact.attributes(),
                    fact.evidenceIds(), nodesById, nodeIdsByStructuralKey);
            default -> invalidGraph("지원하지 않는 Fact 유형");
        }
    }

    // 동일 Stable ID의 구조 속성 병합 및 Evidence 합집합
    private void addNode(String serviceId, NodeType type, String structuralKey, String label, Map<String, String> attributes,
                         List<String> evidenceIds, Map<String, GraphNode> nodesById, Map<String, Set<String>> nodeIdsByStructuralKey) {
        String nodeId = idGenerator.generate(serviceId, type, structuralKey);
        nodeIdsByStructuralKey.computeIfAbsent(structuralKey, ignored -> new LinkedHashSet<>()).add(nodeId);
        GraphNode existing = nodesById.get(nodeId);
        if (existing == null) {
            nodesById.put(nodeId, new GraphNode(nodeId, type, serviceId, label, attributes, sortedIds(evidenceIds)));
            return;
        }
        if (existing.type() != type || !existing.serviceId().equals(serviceId)) {
            invalidGraph("Node 식별 충돌");
        }
        nodesById.put(nodeId, new GraphNode(nodeId, type, serviceId,
                presentationValue(existing.label(), label), mergeAttributes(existing.attributes(), attributes),
                mergedEvidence(existing.evidenceIds(), evidenceIds)));
    }

    // Relation 구조 키를 단일 Node 후보로 해석한 뒤 Stable Edge ID 생성
    private void addRelation(Relation relation, Map<String, Evidence> evidenceById, Map<String, GraphNode> nodesById,
                             Map<String, Set<String>> nodeIdsByStructuralKey, Map<String, GraphEdge> edgesById) {
        if (relation == null || relation.type() == null || isBlank(relation.sourceKey()) || isBlank(relation.targetKey())) {
            invalidGraph("Relation 구조 오류");
        }
        validateEvidenceIds(relation.evidenceIds(), evidenceById);
        if (relation.type() == EdgeType.FRAMEWORK_RELATION
                && !MapInBootConstants.FrameworkRelationKind.supports(
                        relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND))) {
            invalidGraph("지원하지 않는 Framework Relation 유형");
        }
        String sourceId = resolvedNodeId(relation.sourceKey(), nodeIdsByStructuralKey);
        String targetId = resolvedNodeId(relation.targetKey(), nodeIdsByStructuralKey);
        if (!nodesById.containsKey(sourceId) || !nodesById.containsKey(targetId)) {
            invalidGraph("Relation Node 참조 누락");
        }
        if (relation.type() == EdgeType.FRAMEWORK_RELATION
                && MapInBootConstants.FrameworkRelationKind.CANDIDATE_TARGET.equals(
                        relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                && (!MapInBootConstants.FrameworkObjectKind.INJECTION_SITE.equals(
                                nodesById.get(sourceId).attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                        || !MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(
                                nodesById.get(targetId).attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))) {
            invalidGraph("Candidate Target 관계 방향 오류");
        }
        if (relation.type() == EdgeType.FRAMEWORK_RELATION && relation.confidence() == Confidence.CONFIRMED
                && ("UNKNOWN".equals(nodesById.get(sourceId).attributes()
                                .get(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE))
                        || "UNKNOWN".equals(nodesById.get(targetId).attributes()
                                .get(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE)))) {
            invalidGraph("소유자가 불명확한 Framework 객체의 확정 관계");
        }
        String edgeId = idGenerator.generateEdge(sourceId, targetId, relation.type(), identityAttributes(relation.type(), relation.attributes()));
        GraphEdge existing = edgesById.get(edgeId);
        if (existing == null) {
            edgesById.put(edgeId, new GraphEdge(edgeId, sourceId, targetId, relation.type(), relation.attributes(), relation.confidence(), sortedIds(relation.evidenceIds())));
            return;
        }
        if (!existing.sourceId().equals(sourceId) || !existing.targetId().equals(targetId)
                || existing.type() != relation.type() || existing.confidence() != relation.confidence()) {
            invalidGraph("Edge 식별 충돌");
        }
        edgesById.put(edgeId, new GraphEdge(edgeId, sourceId, targetId, relation.type(),
                mergeAttributes(existing.attributes(), relation.attributes()), relation.confidence(),
                mergedEvidence(existing.evidenceIds(), relation.evidenceIds())));
    }

    // Fact.type별 필수 attributes 및 기존 고정값 계약 검증
    private void validateFact(Fact fact) {
        if (fact == null || isBlank(fact.type()) || isBlank(fact.subjectKey())) {
            invalidGraph("Fact 구조 키 또는 유형 오류");
        }
        List<String> requiredAttributes = REQUIRED_FACT_ATTRIBUTES.get(fact.type());
        if (requiredAttributes == null) {
            invalidGraph("지원하지 않는 Fact 유형");
        }
        for (String key : requiredAttributes) {
            if (isBlank(fact.attributes().get(key))) {
                invalidGraph("Fact 필수 속성 누락");
            }
        }
        if (MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type())
                && !MapInBootConstants.FrameworkObjectKind.supports(
                        fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))) {
            invalidGraph("지원하지 않는 Framework 객체 유형");
        }
        if (MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type())) {
            String ownerConfidence = fact.attributes().get(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE);
            if (ownerConfidence != null && !Set.of("CONFIRMED", "LIKELY", "UNKNOWN").contains(ownerConfidence)) {
                invalidGraph("Framework 객체 소유자 확신도 오류");
            }
        }
        if (MapInBootConstants.FactType.FILTER_REGISTRATION.equals(fact.type())
                && !Set.of(MapInBootConstants.RegistrationKind.SERVLET, MapInBootConstants.RegistrationKind.SECURITY)
                        .contains(fact.attributes().get(MapInBootConstants.FactAttribute.REGISTRATION_KIND))) {
            invalidGraph("Filter 등록 유형 오류");
        }
        if (MapInBootConstants.FactType.BUSINESS_SECURITY_STATE.equals(fact.type())
                && !Set.of(MapInBootConstants.StateAction.PRODUCES, MapInBootConstants.StateAction.REQUIRES)
                        .contains(fact.attributes().get(MapInBootConstants.FactAttribute.STATE_ACTION))) {
            invalidGraph("업무 보안 상태 동작 오류");
        }
        if (MapInBootConstants.FactType.OBJECT_AUTHORIZATION_REQUIREMENT.equals(fact.type())
                && !Set.of("OWNER", "ASSIGNMENT").contains(fact.attributes().get(MapInBootConstants.FactAttribute.REQUIREMENT_KIND))) {
            invalidGraph("객체 인가 요구 유형 오류");
        }
        if (MapInBootConstants.FactType.OBJECT_ACCESS_PATH.equals(fact.type())
                && !Set.of("GUARDED", "UNGUARDED", "SOURCE_MISMATCH", "UNRESOLVED")
                .contains(fact.attributes().get(MapInBootConstants.FactAttribute.PATH_OUTCOME))) {
            invalidGraph("객체 접근 경로 결과 오류");
        }
        if (MapInBootConstants.FactType.OBJECT_ACCESS_PATH.equals(fact.type())
                && !Set.of("COMPLETE_SUPPORTED_PATH", "INCOMPLETE").contains(fact.attributes().get(MapInBootConstants.FactAttribute.COVERAGE))) {
            invalidGraph("객체 접근 경로 범위 오류");
        }
        if (MapInBootConstants.FactType.BUSINESS_STATE_EVALUATION.equals(fact.type())
                && !Set.of("ENFORCED", "BYPASS_PATH", "UNRESOLVED")
                .contains(fact.attributes().get(MapInBootConstants.FactAttribute.PATH_OUTCOME))) {
            invalidGraph("업무 상태 평가 결과 오류");
        }
        if (MapInBootConstants.FactType.BUSINESS_STATE_EVALUATION.equals(fact.type())
                && !Set.of("COMPLETE_SUPPORTED_PATH", "INCOMPLETE")
                .contains(fact.attributes().get(MapInBootConstants.FactAttribute.COVERAGE))) {
            invalidGraph("업무 상태 평가 범위 오류");
        }
        if (MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type()) && !fact.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD).equals(fact.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD).toUpperCase(Locale.ROOT))) {
            invalidGraph("HTTP Method 형식 오류");
        }
    }

    private Map<String, String> withFactType(Fact fact) {
        Map<String, String> attributes = new TreeMap<>(fact.attributes());
        attributes.put(MapInBootConstants.GraphAttribute.FACT_TYPE, fact.type());
        return Map.copyOf(attributes);
    }

    // 명시된 구조 식별 속성만 Edge ID 입력으로 선택
    private Map<String, String> identityAttributes(EdgeType type, Map<String, String> attributes) {
        Map<String, String> selected = new TreeMap<>();
        attributes.forEach((key, value) -> {
            if (!isPresentationAttribute(key) && (IDENTITY_ATTRIBUTES.contains(key)
                    || type == EdgeType.MATCHED_BY && MATCHER_IDENTITY_ATTRIBUTES.contains(key)
                    || type == EdgeType.FILTERED_BY && FILTER_IDENTITY_ATTRIBUTES.contains(key)
                    || type == EdgeType.FRAMEWORK_RELATION
                            && MapInBootConstants.RelationAttribute.RELATION_KIND.equals(key))) {
                selected.put(key, value);
            }
        });
        return selected;
    }

    // Evidence ID별 단일 근거 확인
    private Map<String, Evidence> evidenceById(List<Evidence> evidence) {
        Map<String, Evidence> evidenceById = new HashMap<>();
        for (Evidence item : evidence) {
            if (item == null || isBlank(item.id())) {
                invalidGraph("Evidence 식별자 오류");
            }
            Evidence existing = evidenceById.putIfAbsent(item.id(), item);
            if (existing != null && !existing.equals(item)) {
                invalidGraph("Evidence 식별 충돌");
            }
        }
        return evidenceById;
    }

    // 동일 구조 키의 다중 Node 후보에 대한 임의 Relation 연결 방지
    private String resolvedNodeId(String structuralKey, Map<String, Set<String>> nodeIdsByStructuralKey) {
        Set<String> nodeIds = nodeIdsByStructuralKey.get(structuralKey);
        if (nodeIds == null || nodeIds.isEmpty()) {
            invalidGraph("Relation Node 참조 누락");
        }
        if (nodeIds.size() != 1) {
            invalidGraph("Relation Node 참조 모호성");
        }
        return nodeIds.iterator().next();
    }

    // 구조 충돌 차단 및 표시 속성의 결정적 보존
    private Map<String, String> mergeAttributes(Map<String, String> first, Map<String, String> second) {
        Map<String, String> merged = new TreeMap<>(first);
        for (Map.Entry<String, String> entry : second.entrySet()) {
            String existing = merged.get(entry.getKey());
            if (existing == null || existing.equals(entry.getValue())) {
                merged.put(entry.getKey(), entry.getValue());
            } else if (isPresentationAttribute(entry.getKey())) {
                merged.put(entry.getKey(), presentationValue(existing, entry.getValue()));
            } else {
                invalidGraph("Graph 구조 속성 충돌");
            }
        }
        return Map.copyOf(merged);
    }

    // 표시 값 충돌의 입력 순서 독립적 선택
    private String presentationValue(String first, String second) {
        if (first == null) {
            return second;
        }
        if (second == null) {
            return first;
        }
        return first.compareTo(second) <= 0 ? first : second;
    }

    private void validateEvidenceIds(List<String> evidenceIds, Map<String, Evidence> evidenceById) {
        for (String evidenceId : evidenceIds) {
            if (isBlank(evidenceId) || !evidenceById.containsKey(evidenceId)) {
                invalidGraph("Evidence 참조 누락");
            }
        }
    }

    private boolean isPresentationAttribute(String key) {
        String lowerKey = key.toLowerCase(Locale.ROOT);
        return lowerKey.endsWith("label") || lowerKey.startsWith("display") || lowerKey.startsWith("ui")
                || lowerKey.equals("collectedat") || lowerKey.equals("capturedat") || lowerKey.equals("timestamp");
    }

    private List<String> mergedEvidence(List<String> first, List<String> second) {
        TreeSet<String> merged = new TreeSet<>(first);
        merged.addAll(second);
        return List.copyOf(merged);
    }

    private List<String> sortedIds(List<String> ids) {
        return List.copyOf(new TreeSet<>(ids));
    }

    private <T> List<T> sorted(java.util.Collection<T> values, java.util.function.Function<T, String> id) {
        return values.stream().sorted(Comparator.comparing(id)).toList();
    }

    private void invalidGraph(String message) {
        throw new MapInBootException(ErrorCode.INVALID_GRAPH, message);
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
