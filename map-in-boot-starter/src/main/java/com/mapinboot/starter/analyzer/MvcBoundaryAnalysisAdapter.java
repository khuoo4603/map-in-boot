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
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.graph.StableIdGenerator;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

// 실제 MVC 등록, 요청 선언과 제한된 응답 경계 관계 분석
public class MvcBoundaryAnalysisAdapter extends AbstractAnalysisAdapter {
    private static final String BEAN_KIND = MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION;
    private static final String WEB_API_KIND = MapInBootConstants.FrameworkObjectKind.WEB_API_USAGE;
    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public MvcBoundaryAnalysisAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_MVC_BOUNDARY, "Spring MVC 요청 및 응답 경계 분석",
                Set.of(MapInBootConstants.FactType.ENDPOINT_MAPPING, MapInBootConstants.FactType.FRAMEWORK_OBJECT));
    }

    @Override
    public AnalysisResult analyze(AnalysisContext context) {
        if (context == null || context.collectionReport() == null || context.serviceId() == null
                || context.serviceId().isBlank()) {
            return result(List.of(), List.of(diagnostic("MVC 경계 분석 문맥 부재")), AnalysisStatus.UNKNOWN);
        }

        List<Fact> allFacts = context.collectionReport().facts();
        List<Fact> endpoints = allFacts.stream()
                .filter(fact -> MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type()))
                .sorted(Comparator.comparing(Fact::subjectKey)).toList();
        List<Fact> frameworkFacts = allFacts.stream()
                .filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type()))
                .sorted(Comparator.comparing(Fact::subjectKey)).toList();
        List<Fact> beans = byKind(frameworkFacts, BEAN_KIND);
        List<Fact> modelAttributes = byKind(frameworkFacts, MapInBootConstants.FrameworkObjectKind.MODEL_ATTRIBUTE);
        List<Fact> logicalViews = byKind(frameworkFacts, MapInBootConstants.FrameworkObjectKind.LOGICAL_VIEW);
        List<Fact> jspPages = byKind(frameworkFacts, MapInBootConstants.FrameworkObjectKind.JSP_PAGE);
        List<Fact> servletContexts = byKind(frameworkFacts, MapInBootConstants.FrameworkObjectKind.SERVLET_CONTEXT);
        List<Fact> webCalls = byKind(frameworkFacts, WEB_API_KIND);
        Map<String, Set<String>> endpointContextsByHandler = new HashMap<>();
        for (Fact endpoint : endpoints) {
            String handler = endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
            String ownerContext = endpoint.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID);
            if (handler != null && ownerContext != null) {
                endpointContextsByHandler.computeIfAbsent(handler, ignored -> new HashSet<>()).add(ownerContext);
            }
        }
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        Map<String, Relation> relations = new TreeMap<>();
        boolean partial = incomplete(context, diagnostics);
        AnalysisStatus endpointStatus = context.collectionReport().statusByAdapter()
                .get(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING);
        if (endpoints.isEmpty()) {
            diagnostics.add(diagnostic("등록 Endpoint 근거 부재"));
            return result(List.of(), diagnostics, endpointStatus == AnalysisStatus.PARTIAL
                    ? AnalysisStatus.PARTIAL : AnalysisStatus.UNKNOWN);
        }

        for (Fact endpoint : endpoints) {
            String contextId = endpoint.attributes().get(MapInBootConstants.FrameworkObjectAttribute.HANDLER_BEAN_CONTEXT_ID);
            String beanName = endpoint.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.HANDLER_CANONICAL_BEAN_NAME);
            String handlerType = endpoint.attributes().get(MapInBootConstants.FrameworkObjectAttribute.HANDLER_TYPE);
            String handler = endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
            if (contextId == null || beanName == null || handlerType == null || "UNKNOWN".equals(contextId)
                    || contextId.endsWith("@servlet=UNKNOWN")) {
                if (beanName != null || handlerType != null) {
                    partial = true;
                    diagnostics.add(diagnostic("Handler Bean 소유권·등록명 확인 불가: " + handler));
                }
                continue;
            }
            // 정식 Bean 등록명을 비교하며 Class 이름만으로 연결하지 않음
            List<Fact> candidates = beans.stream()
                    .filter(bean -> contextId.equals(bean.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID)))
                    .filter(bean -> beanName.equals(bean.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                    .filter(bean -> "BEAN".equals(bean.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE)))
                    .toList();
            if (candidates.size() != 1 || !typeMatches(candidates.get(0), handlerType)) {
                partial = true;
                diagnostics.add(diagnostic(candidates.size() > 1
                        ? "Handler Bean 등록명 소유권 모호: " + handler
                        : "Handler Bean 등록명·타입 근거 불일치: " + handler));
                continue;
            }
            Fact bean = candidates.get(0);
            if ("UNKNOWN".equals(bean.attributes().get(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE))) {
                partial = true;
                diagnostics.add(diagnostic("Handler Bean ServletContext 소유 확신도 확인 불가: " + handler));
                continue;
            }
            Confidence ownership = "LIKELY".equals(bean.attributes().get(
                    MapInBootConstants.FactAttribute.OWNER_CONFIDENCE)) ? Confidence.LIKELY : Confidence.CONFIRMED;
            addRelation(context.serviceId(), handler, bean.subjectKey(),
                    MapInBootConstants.FrameworkRelationKind.HANDLES, ownership,
                    Map.of(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, contextId,
                            MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME, beanName),
                    List.of(endpoint, bean), relations);
        }

        for (Fact model : modelAttributes) {
            String handler = model.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
            if (!hasEndpoint(endpointContextsByHandler, handler, model.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))) continue;
            Confidence confidence = declarationEvidence(model, context.collectionReport().evidence())
                    ? Confidence.CONFIRMED : Confidence.LIKELY;
            addRelation(context.serviceId(), handler, model.subjectKey(),
                    MapInBootConstants.FrameworkRelationKind.USES_ATTRIBUTE, confidence,
                    Map.of(MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME,
                                    model.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME),
                            MapInBootConstants.FrameworkObjectAttribute.NAME_STATUS, "DECLARED",
                            "valueObserved", "false"), List.of(model), relations);
        }

        for (Fact view : logicalViews) {
            String handler = view.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
            String ownerContext = view.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID);
            if (!hasEndpoint(endpointContextsByHandler, handler, ownerContext)) continue;
            String directive = view.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DIRECTIVE_KIND);
            if (directive != null) {
                String operation = "REDIRECT".equals(directive) ? "REDIRECT_POSSIBLE" : "FORWARD_POSSIBLE";
                String kind = dispatchRelationKind(operation);
                Map<String, String> attributes = dispatchAttributes(view, operation);
                addRelation(context.serviceId(), handler, view.subjectKey(), kind, Confidence.LIKELY,
                        attributes, List.of(view), relations);
                for (Fact source : endpoints.stream().filter(endpoint -> handler.equals(endpoint.attributes().get(
                                MapInBootConstants.FactAttribute.HANDLER))
                        && ownerContext.equals(endpoint.attributes().get(
                                MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))).toList()) {
                    if ("REDIRECT".equals(directive)) {
                        addRegisteredRedirectTargets(context.serviceId(), source, view, endpoints, servletContexts,
                                kind, attributes, true, relations);
                    } else {
                        addRegisteredDispatchTargets(context.serviceId(), source, view, endpoints,
                                kind, attributes, false,
                                view.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH),
                                relations);
                    }
                }
                continue;
            }
            addRelation(context.serviceId(), handler, view.subjectKey(),
                    MapInBootConstants.FrameworkRelationKind.RENDERS_VIEW, Confidence.LIKELY,
                    Map.of(MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME_STATUS, "LITERAL",
                            MapInBootConstants.FrameworkObjectAttribute.POSSIBILITY, "CODE_SUPPORTED_POSSIBILITY"),
                    List.of(view), relations);
            for (Fact jsp : jspPages) {
                if (!ownerContext.equals(jsp.attributes().get(
                                MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))
                        || !handler.equals(jsp.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                        || !view.attributes().get(MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME)
                                .equals(jsp.attributes().get(MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME))) {
                    continue;
                }
                addRelation(context.serviceId(), view.subjectKey(), jsp.subjectKey(),
                        MapInBootConstants.FrameworkRelationKind.RENDERS_VIEW, Confidence.LIKELY,
                        Map.of(MapInBootConstants.FrameworkObjectAttribute.RESOURCE_STATUS, "EXISTS_UNCOMPILED",
                                MapInBootConstants.FrameworkObjectAttribute.POSSIBILITY,
                                "RESOLVER_RESOURCE_CANDIDATE"), List.of(view, jsp), relations);
            }
        }

        for (Fact call : webCalls) {
            String operation = call.attributes().get(MapInBootConstants.FactAttribute.OPERATION);
            String relationKind = dispatchRelationKind(operation);
            if (relationKind == null) continue;
            String codeLocation = call.attributes().get(MapInBootConstants.FactAttribute.CODE_LOCATION);
            List<Fact> sources = endpoints.stream().filter(endpoint -> codeLocation != null
                            && codeLocation.equals(endpoint.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.HANDLER_CODE_LOCATION)))
                    .toList();
            for (Fact source : sources) {
                String handler = source.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
                Map<String, String> attributes = dispatchAttributes(call, operation);
                addRelation(context.serviceId(), handler, call.subjectKey(), relationKind,
                        Confidence.LIKELY, attributes, List.of(source, call), relations);
                if ("FORWARD_POSSIBLE".equals(operation) || "INCLUDE_POSSIBLE".equals(operation)) {
                    addRegisteredDispatchTargets(context.serviceId(), source, call, endpoints,
                            relationKind, attributes, false,
                            call.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH), relations);
                } else if ("REDIRECT_POSSIBLE".equals(operation)) {
                    addRegisteredRedirectTargets(context.serviceId(), source, call, endpoints, servletContexts,
                            relationKind, attributes, false, relations);
                }
            }
        }

        for (Fact response : byKind(frameworkFacts, MapInBootConstants.FrameworkObjectKind.RESPONSE_TYPE)) {
            if (!"NEW_REQUEST".equals(response.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY))) continue;
            String handler = response.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
            if (!hasEndpoint(endpointContextsByHandler, handler, response.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))) continue;
            Map<String, String> attributes = new TreeMap<>();
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY, "NEW_REQUEST");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.METHOD_TRANSITION, "UNKNOWN");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS,
                    value(response.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS),
                            "DYNAMIC_OR_UNRESOLVED"));
            addRelation(context.serviceId(), handler, response.subjectKey(),
                    MapInBootConstants.FrameworkRelationKind.REDIRECTS_TO, Confidence.LIKELY,
                    attributes, List.of(response), relations);
        }

        return result(List.copyOf(relations.values()), diagnostics,
                partial ? AnalysisStatus.PARTIAL : AnalysisStatus.READY);
    }

    private boolean incomplete(AnalysisContext context, List<AdapterDiagnostic> diagnostics) {
        boolean partial = false;
        for (String adapterId : List.of(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING,
                MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION)) {
            AnalysisStatus status = context.collectionReport().statusByAdapter().get(adapterId);
            if (status == null || status == AnalysisStatus.PARTIAL || status == AnalysisStatus.UNKNOWN) {
                partial = true;
                diagnostics.add(diagnostic("MVC 경계 입력 상태 확인 불가: " + adapterId
                        + (status == null ? " (수집 상태 부재)" : " (" + status + ")")));
            }
        }
        return partial;
    }

    private List<Fact> byKind(List<Fact> facts, String kind) {
        return facts.stream().filter(fact -> kind.equals(fact.attributes().get(
                MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
    }

    private boolean typeMatches(Fact bean, String handlerType) {
        if (handlerType.equals(bean.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE))
                || handlerType.equals(bean.attributes().get(MapInBootConstants.FrameworkObjectAttribute.EXPOSED_TYPE))) {
            return true;
        }
        int count = parseCount(bean.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TYPE_COUNT));
        for (int index = 0; index < count; index++) {
            if (handlerType.equals(bean.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.TYPE_PREFIX + index))) return true;
        }
        return false;
    }

    private int parseCount(String value) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException exception) {
            return 0;
        }
    }

    private boolean hasEndpoint(Map<String, Set<String>> endpointContextsByHandler,
                                String handler, String contextId) {
        return handler != null && contextId != null
                && endpointContextsByHandler.getOrDefault(handler, Set.of()).contains(contextId);
    }

    private boolean declarationEvidence(Fact fact, List<Evidence> evidence) {
        Set<String> ids = new TreeSet<>(fact.evidenceIds());
        return evidence.stream().anyMatch(item -> ids.contains(item.id())
                && item.source() == com.mapinboot.core.common.status.EvidenceSource.DECLARATION);
    }

    private String dispatchRelationKind(String operation) {
        if (operation == null) return null;
        return switch (operation) {
            case "FORWARD_POSSIBLE" -> MapInBootConstants.FrameworkRelationKind.FORWARDS_TO;
            case "INCLUDE_POSSIBLE" -> MapInBootConstants.FrameworkRelationKind.INCLUDES;
            case "REDIRECT_POSSIBLE" -> MapInBootConstants.FrameworkRelationKind.REDIRECTS_TO;
            case "ERROR_DISPATCH_POSSIBLE" -> MapInBootConstants.FrameworkRelationKind.ERROR_DISPATCHES_TO;
            default -> null;
        };
    }

    private Map<String, String> dispatchAttributes(Fact call, String operation) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OPERATION, operation);
        String boundary = "REDIRECT_POSSIBLE".equals(operation) ? "NEW_REQUEST" : "SAME_REQUEST";
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY, boundary);
        if ("REDIRECT_POSSIBLE".equals(operation)) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.METHOD_TRANSITION, "UNKNOWN");
        }
        if ("FORWARD_POSSIBLE".equals(operation)) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DISPATCHER_TYPE, "FORWARD");
        } else if ("INCLUDE_POSSIBLE".equals(operation)) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DISPATCHER_TYPE, "INCLUDE");
        }
        for (String key : List.of(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH,
                MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS,
                MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_SCOPE,
                MapInBootConstants.FrameworkObjectAttribute.CALL_CONFIDENCE)) {
            String value = call.attributes().get(key);
            if (value != null) attributes.put(key, value);
        }
        return attributes;
    }

    private void addRegisteredDispatchTargets(String serviceId, Fact source, Fact call, List<Fact> endpoints,
                                              String relationKind, Map<String, String> attributes,
                                              boolean redirect, String targetPath, Map<String, Relation> relations) {
        String targetStatus = call.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS);
        if (targetPath == null || !("LITERAL".equals(targetStatus) || "LITERAL_PATH_ONLY".equals(targetStatus))) return;
        String ownerContext = source.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID);
        String requestMethod = source.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD);
        for (Fact target : endpoints) {
            if (!ownerContext.equals(target.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))
                    || !targetPath.equals(target.attributes().get(MapInBootConstants.FactAttribute.PATH))
                    || !redirect && !methodCompatible(requestMethod,
                            target.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD))) {
                continue;
            }
            Map<String, String> targetAttributes = new TreeMap<>(attributes);
            targetAttributes.put("selectionStatus", redirect ? "NEW_REQUEST_METHOD_UNKNOWN"
                    : hasConditions(target) ? "CONDITION_DEPENDENT_POSSIBILITY" : "REGISTERED_POSSIBILITY");
            targetAttributes.put("targetMethod", target.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD));
            addRelation(serviceId, source.attributes().get(MapInBootConstants.FactAttribute.HANDLER),
                    target.subjectKey(), relationKind, Confidence.LIKELY, targetAttributes,
                    List.of(source, call, target), relations);
        }
    }

    private void addRegisteredRedirectTargets(String serviceId, Fact source, Fact call, List<Fact> endpoints,
                                              List<Fact> servletContexts, String relationKind,
                                              Map<String, String> attributes, boolean contextRelative,
                                              Map<String, Relation> relations) {
        String ownerContext = source.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID);
        List<Fact> ownedContexts = servletContexts.stream().filter(fact -> ownerContext.equals(fact.attributes()
                .get(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))).toList();
        if (ownedContexts.size() != 1) return;
        String contextPath = ownedContexts.get(0).attributes().get(MapInBootConstants.FrameworkObjectAttribute.CONTEXT_PATH);
        String targetPath = call.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH);
        String targetStatus = call.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS);
        // 확인된 Web Context와 절대 경로 리터럴만 Redirect 대상 근거로 사용
        if (contextPath == null || "UNKNOWN".equals(contextPath) || targetPath == null
                || !targetPath.startsWith("/") || targetPath.startsWith("//")
                || !("LITERAL".equals(targetStatus) || "LITERAL_PATH_ONLY".equals(targetStatus))) return;
        String localPath = targetPath;
        // Spring redirect view의 Context 상대 경로와 Servlet Location의 서버 루트 경로 구분
        if (!contextRelative && !contextPath.isEmpty()) {
            if (targetPath.equals(contextPath)) {
                localPath = "/";
            } else if (targetPath.startsWith(contextPath + "/")) {
                localPath = targetPath.substring(contextPath.length());
            } else {
                return;
            }
        }
        addRegisteredDispatchTargets(serviceId, source, call, endpoints, relationKind, attributes, true,
                localPath, relations);
    }

    private boolean methodCompatible(String sourceMethod, String targetMethod) {
        return "ANY".equals(sourceMethod) || "ANY".equals(targetMethod)
                || sourceMethod != null && sourceMethod.equals(targetMethod);
    }

    private boolean hasConditions(Fact endpoint) {
        return endpoint.attributes().keySet().stream().anyMatch(key -> Set.of(
                "params", "headers", "consumes", "produces", "version").contains(key));
    }

    private void addRelation(String serviceId, String source, String target, String kind, Confidence confidence,
                             Map<String, String> attributes, List<Fact> evidenceFacts,
                             Map<String, Relation> relations) {
        TreeSet<String> evidenceIds = new TreeSet<>();
        evidenceFacts.forEach(fact -> evidenceIds.addAll(fact.evidenceIds()));
        Map<String, String> values = new TreeMap<>(attributes);
        values.put(MapInBootConstants.RelationAttribute.RELATION_KIND, kind);
        String id = idGenerator.structuralKey("mvc-boundary-relation", serviceId, source, target, kind);
        Relation relation = new Relation(id, source, target, EdgeType.FRAMEWORK_RELATION,
                values, confidence, List.copyOf(evidenceIds));
        Relation existing = relations.putIfAbsent(id, relation);
        if (existing != null && !existing.equals(relation)) {
            TreeSet<String> mergedEvidence = new TreeSet<>(existing.evidenceIds());
            mergedEvidence.addAll(relation.evidenceIds());
            Map<String, String> mergedAttributes = new TreeMap<>(existing.attributes());
            relation.attributes().forEach((key, value) -> mergedAttributes.merge(key, value,
                    (existingValue, incomingValue) -> existingValue.equals(incomingValue)
                            ? existingValue : "UNKNOWN"));
            relations.put(id, new Relation(id, source, target, EdgeType.FRAMEWORK_RELATION,
                    mergedAttributes, confidence, List.copyOf(mergedEvidence)));
        }
    }

    private String value(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }

    private AdapterDiagnostic diagnostic(String message) {
        return new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, message);
    }

    private AnalysisResult result(List<Relation> relations, List<AdapterDiagnostic> diagnostics,
                                  AnalysisStatus status) {
        return new AnalysisResult(id(), relations, List.of(), status, diagnostics);
    }
}
