package com.mapinboot.starter.collector;

import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.HandlerSignature;
import com.mapinboot.core.analysis.bytecode.ClassBytecodeScanner;
import com.mapinboot.core.collection.AbstractCollectorAdapter;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.graph.StableIdGenerator;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.lang.reflect.Type;
import java.util.HashSet;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import jakarta.servlet.ServletContext;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.BeanUtils;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.BridgeMethodResolver;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.http.server.PathContainer;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.ViewResolver;
import org.springframework.web.servlet.view.InternalResourceViewResolver;
import org.springframework.web.servlet.view.UrlBasedViewResolver;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.condition.PathPatternsRequestCondition;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

// Spring MVC Runtime Endpoint 수집기
public class EndpointMappingCollectorAdapter extends AbstractCollectorAdapter {
    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public EndpointMappingCollectorAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING, "Spring MVC 등록 Endpoint 및 경계 수집",
                Set.of(MapInBootConstants.FactType.ENDPOINT_MAPPING, MapInBootConstants.FactType.FRAMEWORK_OBJECT));
    }

    @Override
    public CollectionResult collect(CollectionContext context) {
        if (context == null || context.applicationContext() == null || isBlank(context.serviceId())) {
            return CollectionResult.unavailable(id(), "수집 실행 문맥 또는 서비스 식별 정보 부재");
        }

        ApplicationContext applicationContext = context.applicationContext();
        MvcContextInventory.Inventory inventory = MvcContextInventory.find(applicationContext);
        Map<String, OwnedMapping> mappings = new TreeMap<>();
        IdentityHashMap<RequestMappingHandlerMapping, Boolean> seen = new IdentityHashMap<>();
        for (ApplicationContext owner : inventory.contexts()) {
            if (!(owner instanceof ConfigurableApplicationContext configurable)) continue;
            var beanFactory = configurable.getBeanFactory();
            for (String name : beanFactory.getBeanNamesForType(RequestMappingHandlerMapping.class, false, false)) {
                if (!beanFactory.containsSingleton(name)) continue;
                Object bean = beanFactory.getSingleton(name);
                if (bean instanceof RequestMappingHandlerMapping mapping && seen.put(mapping, Boolean.TRUE) == null) {
                    String mappingName = MvcContextInventory.mappingName(inventory, applicationContext, owner, name);
                    mappings.put(mappingName, new OwnedMapping(inventory, owner,
                            MvcContextInventory.contextScope(inventory, owner), mappingName, mapping));
                }
            }
        }
        if (mappings.isEmpty()) {
            return CollectionResult.unavailable(id(), "RequestMappingHandlerMapping 미등록");
        }

        List<Fact> facts = new ArrayList<>();
        List<Evidence> evidence = new ArrayList<>();
        Map<String, FactDraft> boundaryFacts = new TreeMap<>();
        Map<Class<?>, ClassBytecodeScanner.CombinedScanResult> scans = new IdentityHashMap<>();
        Map<ServletContext, Map<String, JspMetadataReader.Result>> jspMetadataCache = new IdentityHashMap<>();
        Map<ApplicationContext, ResolverScan> resolverScans = new IdentityHashMap<>();
        Set<String> scannedHandlers = new HashSet<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        boolean partial = !inventory.complete();
        if (partial) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                    "ServletContext의 DispatcherServlet 하위 MVC Context 일부 조회 실패"));
        }

        for (Map.Entry<String, OwnedMapping> mappingEntry : mappings.entrySet()) {
            List<Map.Entry<RequestMappingInfo, HandlerMethod>> entries;
            try {
                entries = new ArrayList<>(mappingEntry.getValue().mapping().getHandlerMethods().entrySet());
            } catch (RuntimeException exception) {
                partial = true;
                diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "HandlerMapping 등록 정보 조회 실패"));
                continue;
            }
            entries.sort(Comparator.comparing(entry -> entry.getKey().toString()));
            // 실제 등록된 Mapping을 수집하고 사용자 정의 조건은 평가 가능한 Endpoint로 추정하지 않음
            for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : entries) {
                try {
                    partial |= collectMapping(context.serviceId(), mappingEntry.getValue(), entry.getKey(),
                            entry.getValue(), facts, boundaryFacts, evidence, diagnostics, scans,
                            jspMetadataCache, resolverScans, scannedHandlers);
                } catch (RuntimeException exception) {
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "Endpoint 등록 정보 처리 실패"));
                }
            }
        }
        boundaryFacts.values().forEach(draft -> facts.add(draft.toFact()));
        return new CollectionResult(id(), facts, evidence,
                partial ? AnalysisStatus.PARTIAL : AnalysisStatus.READY, diagnostics);
    }

    private boolean collectMapping(
            String serviceId,
            OwnedMapping owner,
            RequestMappingInfo mapping,
            HandlerMethod handlerMethod,
            List<Fact> facts,
            Map<String, FactDraft> boundaryFacts,
            List<Evidence> evidence,
            List<AdapterDiagnostic> diagnostics,
            Map<Class<?>, ClassBytecodeScanner.CombinedScanResult> scans,
            Map<ServletContext, Map<String, JspMetadataReader.Result>> jspMetadataCache,
            Map<ApplicationContext, ResolverScan> resolverScans,
            Set<String> scannedHandlers
    ) {
        if (mapping.getCustomCondition() != null) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, "사용자 정의 Endpoint 조건 미지원"));
            return true;
        }
        String handler = handler(handlerMethod);
        String mappingName = owner.mappingName();
        List<String> methods = mapping.getMethodsCondition().getMethods().stream()
                .map(RequestMethod::name).sorted().toList();
        List<String> paths = mapping.getPatternValues().stream().filter(path -> !isBlank(path)).sorted().toList();
        if (isBlank(handler) || paths.isEmpty()) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, "Endpoint 필수 등록 정보 부재"));
            return true;
        }
        String pathPatternSettings = mvcPathPatternSettings(mapping);
        if ("UNKNOWN".equals(pathPatternSettings)) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE,
                    "MVC PathPattern 설정 확인 실패"));
        }
        if (methods.isEmpty()) {
            methods = List.of("ANY");
        }

        Map<String, String> conditions = conditions(mapping);
        HandlerBeanRegistration beanRegistration = handlerBeanRegistration(owner, handlerMethod);
        Method codeMethod = BridgeMethodResolver.findBridgedMethod(handlerMethod.getMethod());
        String codeLocation = codeLocation(codeMethod);
        String conditionKey = conditions.entrySet().stream()
                .map(entry -> entry.getKey() + "=" + entry.getValue())
                .collect(Collectors.joining("|"));
        for (String method : methods) {
            for (String path : paths) {
                String subjectKey = "endpoint|" + mappingName + "|" + method + "|" + path + "|" + handler + "|" + conditionKey;
                String evidenceId = idGenerator.generate(serviceId, NodeType.ENDPOINT, "evidence|" + subjectKey);
                Map<String, String> attributes = new TreeMap<>(conditions);
                attributes.put(MapInBootConstants.FactAttribute.HTTP_METHOD, method);
                attributes.put(MapInBootConstants.FactAttribute.PATH, path);
                attributes.put(MapInBootConstants.FactAttribute.HANDLER, handler);
                attributes.put(MapInBootConstants.FactAttribute.HANDLER_MAPPING, mappingName);
                attributes.put(MapInBootConstants.FactAttribute.MVC_PATH_PATTERN_SETTINGS, pathPatternSettings);
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
                attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE,
                        ambiguousContext(owner.contextId()) ? "UNKNOWN" : "CONFIRMED");
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_TYPE,
                        handlerMethod.getBeanType().getName());
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_CODE_LOCATION, codeLocation);
                if (beanRegistration != null) {
                    attributes.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_BEAN_NAME,
                            beanRegistration.handlerName());
                    attributes.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_CANONICAL_BEAN_NAME,
                            beanRegistration.registrationName());
                    attributes.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_BEAN_CONTEXT_ID,
                            beanRegistration.contextId());
                }
                facts.add(new Fact(
                        idGenerator.generate(serviceId, NodeType.ENDPOINT, "fact|" + subjectKey),
                        MapInBootConstants.FactType.ENDPOINT_MAPPING, subjectKey, attributes, List.of(evidenceId)));
                evidence.add(new Evidence(evidenceId, EvidenceSource.RUNTIME, mappingName + ":" + handler,
                        "등록 Endpoint: " + method + " " + path));
            }
        }
        boolean handlerPartial = scannedHandlers.add(owner.contextId() + "|" + handler)
                && collectHandlerFacts(serviceId, owner, handlerMethod, codeMethod, handler, beanRegistration,
                        codeLocation,
                        boundaryFacts, evidence, diagnostics, scans, jspMetadataCache, resolverScans);
        return "UNKNOWN".equals(pathPatternSettings) || handlerPartial;
    }

    private boolean collectHandlerFacts(String serviceId, OwnedMapping owner, HandlerMethod handlerMethod,
                                        Method codeMethod,
                                        String handler, HandlerBeanRegistration beanRegistration, String codeLocation,
                                        Map<String, FactDraft> facts, List<Evidence> evidence,
                                        List<AdapterDiagnostic> diagnostics,
                                        Map<Class<?>, ClassBytecodeScanner.CombinedScanResult> scans,
                                        Map<ServletContext, Map<String, JspMetadataReader.Result>> jspMetadataCache,
                                        Map<ApplicationContext, ResolverScan> resolverScans) {
        Method method = handlerMethod.getMethod();
        Class<?> handlerType = handlerMethod.getBeanType();
        ClassBytecodeScanner.CombinedScanResult scan = scans.computeIfAbsent(codeMethod.getDeclaringClass(),
                ClassBytecodeScanner::scanCombined);
        boolean bodyResponse = AnnotatedElementUtils.hasAnnotation(handlerType, RestController.class)
                || AnnotatedElementUtils.hasAnnotation(handlerType, ResponseBody.class)
                || AnnotatedElementUtils.hasAnnotation(method, ResponseBody.class);
        String returnKind = responseKind(bodyResponse, method.getReturnType());
        int dynamicModelAttributes = 0;
        List<String> literalViews = new ArrayList<>();
        boolean redirectBuilder = false;
        String redirectStatus = null;
        for (ClassBytecodeScanner.LiteralReturn literal : scan.simple().literalReturns()) {
            if (codeLocation.equals(literal.codeLocation()) && "LOGICAL_VIEW_RETURN".equals(returnKind)) {
                literalViews.add(literal.value());
            }
        }
        for (ClassBytecodeScanner.CallSite call : scan.detailed().calls()) {
            if (!codeLocation.equals(call.codeLocation())) continue;
            String callOwner = call.owner().replace('/', '.');
            if (modelOperation(callOwner, call.name(), call.descriptor())) {
                String name = call.argumentLiteral(0);
                if (name == null || name.isBlank()) {
                    dynamicModelAttributes++;
                } else {
                    String valueType = call.argumentLiteral(1) == null ? "UNKNOWN" : String.class.getName();
                    addModelAttribute(serviceId, owner.contextId(), handler, name, valueType,
                            call.codeLocation(), call.occurrence(), EvidenceSource.CODE_PATTERN, facts, evidence);
                }
            }
            if (ModelAndView.class.getName().equals(callOwner)
                    && (("<init>".equals(call.name()) && call.descriptor().startsWith("(Ljava/lang/String;"))
                    || ("setViewName".equals(call.name()) && "(Ljava/lang/String;)V".equals(call.descriptor())))) {
                String viewName = call.argumentLiteral(0);
                if (viewName != null && !viewName.isBlank()) literalViews.add(viewName);
            }
            if (callOwner.startsWith("org.springframework.http.ResponseEntity")
                    && "header".equals(call.name()) && "Location".equals(call.argumentLiteral(0))) {
                ClassBytecodeScanner.InvocationOrigin origin = call.receiverOrigin();
                if (origin != null && "org/springframework/http/ResponseEntity".equals(origin.owner())
                        && "status".equals(origin.name()) && !origin.primitiveArgumentConstants().isEmpty()
                        && isRedirectStatus(origin.primitiveArgumentConstants().get(0))) {
                    redirectBuilder = true;
                    redirectStatus = origin.primitiveArgumentConstants().get(0);
                }
            }
        }

        boolean partial = scan.simple().diagnostic() != null || scan.detailed().diagnostic() != null;
        if (partial) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                    "등록 Handler의 제한된 Code Evidence 조회 불가: " + handler));
        }
        for (Parameter parameter : method.getParameters()) {
            addParameterFacts(serviceId, owner.contextId(), handler, method, parameter, facts, evidence);
        }

        Map<String, String> response = new TreeMap<>();
        response.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.RESPONSE_TYPE);
        response.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
        response.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE,
                ambiguousContext(owner.contextId()) ? "UNKNOWN" : "CONFIRMED");
        response.put(MapInBootConstants.FactAttribute.HANDLER, handler);
        response.put(MapInBootConstants.FactAttribute.HANDLER_MAPPING, owner.mappingName());
        response.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_TYPE, handlerType.getName());
        if (beanRegistration != null) {
            response.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_BEAN_NAME,
                    beanRegistration.handlerName());
            response.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_CANONICAL_BEAN_NAME,
                    beanRegistration.registrationName());
            response.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_BEAN_CONTEXT_ID,
                    beanRegistration.contextId());
        }
        response.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_NAME, method.getName());
        response.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_DESCRIPTOR,
                java.lang.invoke.MethodType.methodType(method.getReturnType(), method.getParameterTypes()).descriptorString());
        response.put(MapInBootConstants.FrameworkObjectAttribute.HANDLER_CODE_LOCATION, codeLocation);
        response.put(MapInBootConstants.FrameworkObjectAttribute.RESPONSE_KIND, returnKind);
        response.put(MapInBootConstants.FrameworkObjectAttribute.RETURN_TYPE, method.getReturnType().getName());
        response.put(MapInBootConstants.FrameworkObjectAttribute.GENERIC_RETURN_TYPE,
                method.getGenericReturnType().getTypeName());
        if (dynamicModelAttributes > 0) {
            response.put(MapInBootConstants.FrameworkObjectAttribute.DYNAMIC_MODEL_ATTRIBUTE_COUNT,
                    Integer.toString(dynamicModelAttributes));
        }
        if (redirectBuilder) {
            response.put(MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY, "NEW_REQUEST");
            response.put(MapInBootConstants.FrameworkObjectAttribute.METHOD_TRANSITION, "UNKNOWN");
            response.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS, "DYNAMIC_OR_UNRESOLVED");
            if (redirectStatus != null) response.put("redirectStatus", redirectStatus);
        }
        String responseKey = idGenerator.structuralKey("mvc-response-declaration", serviceId,
                owner.contextId(), handler, returnKind, method.getGenericReturnType().getTypeName());
        addFrameworkFact(serviceId, responseKey, response, EvidenceSource.DECLARATION,
                codeLocation, "Handler 응답 선언", facts, evidence);

        for (String viewName : new TreeSet<>(literalViews)) {
            partial |= addLogicalView(serviceId, owner, handler, viewName, codeLocation,
                    facts, evidence, diagnostics, jspMetadataCache, resolverScans);
        }
        return partial;
    }

    private void addParameterFacts(String serviceId, String contextId, String handler, Method method,
                                   Parameter parameter, Map<String, FactDraft> facts, List<Evidence> evidence) {
        Class<?> type = parameter.getType();
        String boundary = null;
        String annotationType = null;
        String name = null;
        String nameStatus = "NOT_APPLICABLE";
        RequestParam requestParam = parameter.getAnnotation(RequestParam.class);
        PathVariable pathVariable = parameter.getAnnotation(PathVariable.class);
        RequestBody requestBody = parameter.getAnnotation(RequestBody.class);
        ModelAttribute modelAttribute = parameter.getAnnotation(ModelAttribute.class);
        if (requestParam != null) {
            boundary = "REQUEST_PARAM";
            annotationType = RequestParam.class.getName();
            name = annotationName(requestParam.name(), requestParam.value());
            if (name.isBlank() && parameter.isNamePresent()) {
                name = parameter.getName();
                nameStatus = "REFLECTION_METADATA";
            } else {
                nameStatus = name.isBlank() ? "UNRESOLVED" : "DECLARED";
            }
        } else if (pathVariable != null) {
            boundary = "PATH_VARIABLE";
            annotationType = PathVariable.class.getName();
            name = annotationName(pathVariable.name(), pathVariable.value());
            if (name.isBlank() && parameter.isNamePresent()) {
                name = parameter.getName();
                nameStatus = "REFLECTION_METADATA";
            } else {
                nameStatus = name.isBlank() ? "UNRESOLVED" : "DECLARED";
            }
        } else if (requestBody != null) {
            boundary = "REQUEST_BODY";
            annotationType = RequestBody.class.getName();
        } else if (modelAttribute != null) {
            boundary = "MODEL_ATTRIBUTE";
            annotationType = ModelAttribute.class.getName();
            name = annotationName(modelAttribute.name(), modelAttribute.value());
            if (name.isBlank() && parameter.isNamePresent()) {
                name = parameter.getName();
                nameStatus = "REFLECTION_METADATA";
            } else {
                nameStatus = name.isBlank() ? "UNRESOLVED" : "DECLARED";
            }
        } else if (org.springframework.ui.Model.class.isAssignableFrom(type)) {
            boundary = "MODEL_CONTEXT";
            annotationType = "";
        } else if (!BeanUtils.isSimpleProperty(type) && !Map.class.isAssignableFrom(type)
                && !infrastructureParameter(type)) {
            boundary = "IMPLICIT_MODEL_ATTRIBUTE";
            name = parameter.isNamePresent() ? parameter.getName() : "";
            nameStatus = name.isBlank() ? "UNRESOLVED" : "REFLECTION_METADATA";
        }
        if (boundary == null) return;

        Type genericType = parameter.getParameterizedType();
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.REQUEST_TYPE);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, contextId);
        attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE,
                ambiguousContext(contextId) ? "UNKNOWN" : "CONFIRMED");
        attributes.put(MapInBootConstants.FactAttribute.HANDLER, handler);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_NAME, method.getName());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_DESCRIPTOR,
                java.lang.invoke.MethodType.methodType(method.getReturnType(), method.getParameterTypes()).descriptorString());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.PARAMETER_INDEX,
                Integer.toString(parameterIndex(method, parameter)));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.BOUNDARY_KIND, boundary);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE, type.getName());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.GENERIC_TYPE, genericType.getTypeName());
        attributes.put(MapInBootConstants.FactAttribute.ANNOTATION_TYPE,
                annotationType == null ? "" : annotationType);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.NAME_STATUS, nameStatus);
        if (name != null && !name.isBlank()) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME, name);
        }
        String key = idGenerator.structuralKey("mvc-request-declaration", serviceId, contextId, handler,
                attributes.get(MapInBootConstants.FrameworkObjectAttribute.MEMBER_DESCRIPTOR),
                attributes.get(MapInBootConstants.FrameworkObjectAttribute.PARAMETER_INDEX), boundary);
        addFrameworkFact(serviceId, key, attributes, EvidenceSource.DECLARATION,
                handler + "#" + method.getName(), "Handler 매개변수 선언", facts, evidence);

        if ("MODEL_ATTRIBUTE".equals(boundary) || "IMPLICIT_MODEL_ATTRIBUTE".equals(boundary)) {
            if (name != null && !name.isBlank()) {
                addModelAttribute(serviceId, contextId, handler, name, type.getName(),
                        handler + "#" + method.getName(), parameterIndex(method, parameter),
                        EvidenceSource.DECLARATION, facts, evidence);
            }
        }
    }

    private boolean infrastructureParameter(Class<?> type) {
        String packageName = type.getPackageName();
        return packageName.startsWith("java.") || packageName.startsWith("jakarta.")
                || packageName.startsWith("org.springframework.");
    }

    private int parameterIndex(Method method, Parameter parameter) {
        Parameter[] parameters = method.getParameters();
        for (int index = 0; index < parameters.length; index++) {
            if (parameters[index].equals(parameter)) return index;
        }
        return -1;
    }

    private String annotationName(String name, String value) {
        if (name != null && !name.isBlank()) return name;
        return value == null ? "" : value;
    }

    private String responseKind(boolean bodyResponse, Class<?> returnType) {
        if (org.springframework.http.ResponseEntity.class.isAssignableFrom(returnType)
                || org.springframework.http.HttpEntity.class.isAssignableFrom(returnType)) return "HTTP_ENTITY";
        if (bodyResponse) return "RESPONSE_BODY";
        if (ModelAndView.class.isAssignableFrom(returnType)) return "MODEL_AND_VIEW";
        if (org.springframework.web.servlet.View.class.isAssignableFrom(returnType)) return "VIEW_DECLARATION";
        if (org.springframework.ui.Model.class.isAssignableFrom(returnType)) return "MODEL_DECLARATION";
        if (Map.class.isAssignableFrom(returnType)) return "MODEL_MAP_UNRESOLVED";
        if (String.class.equals(returnType)) return "LOGICAL_VIEW_RETURN";
        return "MVC_RETURN_TYPE";
    }

    private boolean modelOperation(String owner, String name, String descriptor) {
        boolean supportedOwner = "org.springframework.ui.Model".equals(owner)
                || "org.springframework.ui.ModelMap".equals(owner)
                || ModelAndView.class.getName().equals(owner);
        boolean supportedName = "addAttribute".equals(name) || "addObject".equals(name);
        return supportedOwner && supportedName && descriptor.startsWith("(Ljava/lang/String;");
    }

    private void addModelAttribute(String serviceId, String contextId, String handler, String name,
                                   String declaredType, String location, int occurrence,
                                   EvidenceSource source,
                                   Map<String, FactDraft> facts, List<Evidence> evidence) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.MODEL_ATTRIBUTE);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, contextId);
        attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE,
                ambiguousContext(contextId) ? "UNKNOWN" : "CONFIRMED");
        attributes.put(MapInBootConstants.FactAttribute.HANDLER, handler);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME, name);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE, declaredType);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.NAME_STATUS, "DECLARED");
        String key = idGenerator.structuralKey("mvc-model-attribute", serviceId, contextId, handler, name);
        addFrameworkFact(serviceId, key, attributes, source,
                location + "|declaration=" + occurrence, "Model 속성 이름 선언 근거", facts, evidence);
    }

    private boolean addLogicalView(String serviceId, OwnedMapping owner, String handler, String viewName,
                                   String location, Map<String, FactDraft> facts, List<Evidence> evidence,
                                   List<AdapterDiagnostic> diagnostics,
                                   Map<ServletContext, Map<String, JspMetadataReader.Result>> jspMetadataCache,
                                   Map<ApplicationContext, ResolverScan> resolverScans) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.LOGICAL_VIEW);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
        attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE,
                ambiguousContext(owner.contextId()) ? "UNKNOWN" : "CONFIRMED");
        attributes.put(MapInBootConstants.FactAttribute.HANDLER, handler);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME, viewName);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME_STATUS, "LITERAL");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.POSSIBILITY, "CODE_SUPPORTED_POSSIBILITY");
        String key = idGenerator.structuralKey("mvc-logical-view", serviceId, owner.contextId(), handler, viewName);
        String directive = viewName.startsWith("redirect:") ? "REDIRECT"
                : viewName.startsWith("forward:") ? "FORWARD" : null;
        if (directive != null) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DIRECTIVE_KIND, directive);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY,
                    "REDIRECT".equals(directive) ? "NEW_REQUEST" : "SAME_REQUEST");
            if ("REDIRECT".equals(directive)) {
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.METHOD_TRANSITION, "UNKNOWN");
            }
            String directiveTarget = viewName.substring(viewName.indexOf(':') + 1);
            String path = safeDirectivePath(directiveTarget);
            if (path != null) {
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH, path);
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS,
                        directiveTarget.contains("?") || directiveTarget.contains("#")
                                ? "LITERAL_PATH_ONLY" : "LITERAL");
            } else {
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS,
                        directiveTarget.startsWith("/") ? "UNSUPPORTED_LITERAL" : "UNSUPPORTED_RELATIVE_BASIS");
            }
        }
        addFrameworkFact(serviceId, key, attributes, EvidenceSource.CODE_PATTERN,
                location, "MVC logical view 이름 Code Evidence", facts, evidence);
        if (directive != null) return false;
        return collectJspCandidate(serviceId, owner, handler, viewName, key, location,
                facts, evidence, diagnostics, jspMetadataCache, resolverScans);
    }

    private String safeDirectivePath(String target) {
        if (target == null || !target.startsWith("/") || target.startsWith("//")) return null;
        String path = target.split("[?#]", 2)[0];
        return safeResourcePath(path);
    }

    private boolean collectJspCandidate(String serviceId, OwnedMapping owner, String handler, String viewName,
                                        String logicalViewKey, String location,
                                        Map<String, FactDraft> facts, List<Evidence> evidence,
                                        List<AdapterDiagnostic> diagnostics,
                                        Map<ServletContext, Map<String, JspMetadataReader.Result>> jspMetadataCache,
                                        Map<ApplicationContext, ResolverScan> resolverScans) {
        if (!(owner.owner() instanceof ConfigurableApplicationContext)) return false;
        ServletContext servletContext = null;
        if (owner.owner() instanceof org.springframework.web.context.WebApplicationContext webContext) {
            try {
                servletContext = webContext.getServletContext();
            } catch (RuntimeException exception) {
                diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                        "JSP 리소스 조회용 ServletContext 확인 실패: " + owner.contextId()));
                return true;
            }
        }
        List<ResolverMetadata> resolvers = new ArrayList<>();
        IdentityHashMap<ViewResolver, Boolean> seenResolvers = new IdentityHashMap<>();
        boolean partial = false;
        ApplicationContext resolverOwner = owner.owner();
        while (resolverOwner != null) {
            ResolverScan scan = resolverScans.computeIfAbsent(resolverOwner,
                    context -> resolveViewResolvers(owner.inventory(), context));
            diagnostics.addAll(scan.diagnostics());
            partial |= scan.partial();
            for (ResolverMetadata metadata : scan.resolvers()) {
                if (seenResolvers.put(metadata.bean(), Boolean.TRUE) == null) resolvers.add(metadata);
            }
            resolverOwner = resolverOwner.getParent();
        }
        if (!resolvers.isEmpty()) {
            Map<String, String> resolverAttributes = new TreeMap<>();
            resolverAttributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                    MapInBootConstants.FrameworkObjectKind.LOGICAL_VIEW);
            resolverAttributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
            resolverAttributes.put(MapInBootConstants.FactAttribute.HANDLER, handler);
            resolverAttributes.put(MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME, viewName);
            resolverAttributes.put(MapInBootConstants.FrameworkObjectAttribute.VIEW_RESOLVER_COUNT,
                    Integer.toString(resolvers.size()));
            for (int index = 0; index < resolvers.size(); index++) {
                ResolverMetadata resolver = resolvers.get(index);
                String prefix = MapInBootConstants.FrameworkObjectAttribute.VIEW_RESOLVER_PREFIX + index + ".";
                resolverAttributes.put(prefix + "registrationName", resolver.name());
                resolverAttributes.put(prefix + "type", resolver.bean().getClass().getName());
                resolverAttributes.put(prefix + MapInBootConstants.FrameworkObjectAttribute.VIEW_RESOLVER_CONTEXT_ID,
                        resolver.ownerContextId());
                resolverAttributes.put(prefix + "prefix", known(resolver.prefix()));
                resolverAttributes.put(prefix + "suffix", known(resolver.suffix()));
            }
            addFrameworkFact(serviceId, logicalViewKey, resolverAttributes, EvidenceSource.RUNTIME,
                    owner.contextId(), "실제 등록 ViewResolver 메타데이터", facts, evidence);
        }
        if (servletContext == null) {
            boolean incomplete = resolvers.stream().anyMatch(resolver ->
                    resolver.bean() instanceof InternalResourceViewResolver);
            if (incomplete) diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                    "JSP 리소스 조회용 ServletContext 미확인: " + owner.contextId()));
            return incomplete;
        }
        for (ResolverMetadata metadata : resolvers) {
            if (!(metadata.bean() instanceof InternalResourceViewResolver)) continue;
            String prefix = metadata.prefix();
            String suffix = metadata.suffix();
            if (prefix == null || suffix == null) {
                partial = true;
                diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                        "ViewResolver prefix/suffix 메타데이터 조회 불가: " + metadata.name()));
                continue;
            }
            String path = safeResourcePath(prefix + viewName + suffix);
            if (path == null) continue;
            try {
                if (servletContext.getResource(path) == null) continue;
            } catch (java.net.MalformedURLException | RuntimeException exception) {
                partial = true;
                diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                        "JSP 리소스 존재 메타데이터 조회 실패: " + path));
                continue;
            }
            JspMetadataReader.Result jspMetadata = JspMetadataReader.read(servletContext, path, jspMetadataCache);
            if (!"READ".equals(jspMetadata.status())) {
                partial = true;
                diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                        "JSP 구조 메타데이터 제한 판독 불가: " + path));
            }
            Map<String, String> attributes = new TreeMap<>();
            attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                    MapInBootConstants.FrameworkObjectKind.JSP_PAGE);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
            attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE,
                    ambiguousContext(owner.contextId()) ? "UNKNOWN" : "CONFIRMED");
            attributes.put(MapInBootConstants.FactAttribute.HANDLER, handler);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME, viewName);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.VIEW_RESOLVER_TYPE,
                    metadata.bean().getClass().getName());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.VIEW_PREFIX, prefix);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.VIEW_SUFFIX, suffix);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.RESOURCE_PATH, path);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.RESOURCE_STATUS, "EXISTS_UNCOMPILED");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.JSP_METADATA_STATUS, jspMetadata.status());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.JSP_USE_BEAN_COUNT,
                    Integer.toString(jspMetadata.useBeans().size()));
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.JSP_INCLUDE_COUNT,
                    Integer.toString(jspMetadata.includes().size()));
            for (int index = 0; index < jspMetadata.includes().size(); index++) {
                JspMetadataReader.Reference reference = jspMetadata.includes().get(index);
                String metadataPrefix = MapInBootConstants.FrameworkObjectAttribute.JSP_INCLUDE_PREFIX + index + ".";
                attributes.put(metadataPrefix + "kind", reference.kind());
                attributes.put(metadataPrefix + "path", reference.path());
                attributes.put(metadataPrefix + "status", reference.status());
            }
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.JSP_FORWARD_COUNT,
                    Integer.toString(jspMetadata.forwards().size()));
            for (int index = 0; index < jspMetadata.forwards().size(); index++) {
                JspMetadataReader.Reference reference = jspMetadata.forwards().get(index);
                String metadataPrefix = MapInBootConstants.FrameworkObjectAttribute.JSP_FORWARD_PREFIX + index + ".";
                attributes.put(metadataPrefix + "kind", reference.kind());
                attributes.put(metadataPrefix + "path", reference.path());
                attributes.put(metadataPrefix + "status", reference.status());
            }
            String key = idGenerator.structuralKey("mvc-jsp-resource", serviceId, owner.contextId(), handler,
                    viewName, path);
            addFrameworkFact(serviceId, key, attributes, EvidenceSource.RUNTIME,
                    metadata.name() + ":" + location, "ViewResolver 설정 및 JSP 리소스 존재 메타데이터", facts, evidence);
            addJspUseBeanFacts(serviceId, owner, handler, path, key, jspMetadata.useBeans(), facts, evidence);
        }
        return partial;
    }

    private ResolverScan resolveViewResolvers(MvcContextInventory.Inventory inventory, ApplicationContext context) {
        if (!(context instanceof ConfigurableApplicationContext configurable)) {
            return new ResolverScan(List.of(), List.of());
        }
        ConfigurableListableBeanFactory beanFactory = configurable.getBeanFactory();
        String contextId = MvcContextInventory.contextScope(inventory, context);
        List<ResolverMetadata> resolvers = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        try {
            for (String name : new TreeSet<>(java.util.Arrays.asList(
                    beanFactory.getBeanNamesForType(ViewResolver.class, false, false)))) {
                try {
                    if (!beanFactory.containsSingleton(name)) continue;
                    Object resolver = beanFactory.getSingleton(name);
                    if (!(resolver instanceof ViewResolver viewResolver)) continue;
                    String prefix = resolver instanceof UrlBasedViewResolver urlResolver
                            ? resolverSetting(urlResolver, "prefix") : null;
                    String suffix = resolver instanceof UrlBasedViewResolver urlResolver
                            ? resolverSetting(urlResolver, "suffix") : null;
                    resolvers.add(new ResolverMetadata(name, viewResolver, prefix, suffix, contextId));
                } catch (RuntimeException exception) {
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                            "ViewResolver 등록 정보 조회 실패: " + contextId + ":" + name));
                }
            }
        } catch (RuntimeException exception) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                    "ViewResolver 목록 조회 실패: " + contextId));
        }
        return new ResolverScan(resolvers, diagnostics);
    }

    private void addJspUseBeanFacts(String serviceId, OwnedMapping owner, String handler, String resourcePath,
                                    String jspPageSubjectKey, List<JspMetadataReader.UseBean> useBeans,
                                    Map<String, FactDraft> facts, List<Evidence> evidence) {
        for (JspMetadataReader.UseBean useBean : useBeans) {
            String subjectKey = idGenerator.structuralKey("jsp-use-bean-scope", serviceId, owner.contextId(),
                    handler, resourcePath, Integer.toString(useBean.occurrence()), useBean.id());
            Map<String, String> attributes = new TreeMap<>();
            attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                    MapInBootConstants.FrameworkObjectKind.SCOPE_DECLARATION);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND, "JSP_USE_BEAN");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY, jspPageSubjectKey);
            attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE,
                    ambiguousContext(owner.contextId()) ? "UNKNOWN" : "CONFIRMED");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.RESOURCE_PATH, resourcePath);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.SCOPE_DOMAIN, "JSP");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.SCOPE, useBean.scope());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.SCOPE_SOURCE, useBean.scopeSource());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME, useBean.id());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.NAME_STATUS, useBean.nameStatus());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE,
                    known(useBean.className() == null ? useBean.typeName() : useBean.className()));
            if (useBean.className() != null) attributes.put("className", useBean.className());
            if (useBean.typeName() != null) attributes.put("typeName", useBean.typeName());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.CREATION_CONDITION,
                    useBean.creationCondition());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.MANAGEMENT_CONDITION,
                    jspScopeManagement(useBean.scope()));
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.EXECUTION_STATUS, "NOT_OBSERVED");
            addFrameworkFact(serviceId, subjectKey, attributes, EvidenceSource.DECLARATION,
                    resourcePath + "#jsp:useBean:" + useBean.occurrence(),
                    "JSP JavaBean Scope 선언 메타데이터", facts, evidence);
        }
    }

    private String jspScopeManagement(String scope) {
        return switch (scope) {
            case "page" -> "PAGE_CONTEXT_SCOPE";
            case "request" -> "REQUEST_SCOPE";
            case "session" -> "SESSION_SCOPE";
            case "application" -> "SERVLET_CONTEXT_SCOPE";
            default -> "UNKNOWN";
        };
    }

    private String safeResourcePath(String candidate) {
        if (candidate == null || candidate.isBlank() || !candidate.startsWith("/")) return null;
        if (candidate.contains("\\") || candidate.contains("?") || candidate.contains("#")) return null;
        for (String segment : candidate.split("/")) {
            if (".".equals(segment) || "..".equals(segment)) return null;
        }
        try {
            java.net.URI uri = new java.net.URI(candidate).normalize();
            String path = uri.getPath();
            return uri.getScheme() == null && uri.getRawQuery() == null && uri.getRawFragment() == null
                    && path != null && path.startsWith("/") && !path.contains("/../") ? path : null;
        } catch (java.net.URISyntaxException exception) {
            return null;
        }
    }

    private String known(String value) {
        return value == null ? "UNKNOWN" : value;
    }

    private String resolverSetting(UrlBasedViewResolver resolver, String name) {
        for (Class<?> current = resolver.getClass(); current != null && current != Object.class;
             current = current.getSuperclass()) {
            try {
                Field field = current.getDeclaredField(name);
                if (!field.trySetAccessible()) return null;
                Object value = field.get(resolver);
                return value instanceof String text ? text : null;
            } catch (NoSuchFieldException exception) {
                // 상위 ViewResolver 타입에서 설정 필드를 탐색
            } catch (IllegalAccessException | RuntimeException exception) {
                return null;
            }
        }
        return null;
    }

    private void addFrameworkFact(String serviceId, String key, Map<String, String> attributes,
                                  EvidenceSource source, String location, String summary,
                                  Map<String, FactDraft> facts, List<Evidence> evidence) {
        String subjectKey = key;
        FactDraft draft = facts.get(subjectKey);
        if (draft == null) {
            draft = new FactDraft(idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, subjectKey),
                    MapInBootConstants.FactType.FRAMEWORK_OBJECT, subjectKey, attributes);
            facts.put(subjectKey, draft);
        } else {
            draft.merge(attributes);
        }
        String evidenceId = idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT,
                "evidence|" + subjectKey + "|" + source.name() + "|" + location + "|" + summary);
        draft.evidenceIds().add(evidenceId);
        if (evidence.stream().noneMatch(item -> item.id().equals(evidenceId))) {
            evidence.add(new Evidence(evidenceId, source, location, summary));
        }
    }

    private boolean isRedirectStatus(String value) {
        try {
            int status = Integer.parseInt(value);
            return status >= 300 && status < 400;
        } catch (NumberFormatException exception) {
            return false;
        }
    }

    private boolean ambiguousContext(String contextId) {
        return contextId != null && contextId.endsWith("@servlet=UNKNOWN");
    }

    private HandlerBeanRegistration handlerBeanRegistration(OwnedMapping mapping, HandlerMethod handlerMethod) {
        Object handler = handlerMethod.getBean();
        String handlerName = handler instanceof String name ? name : null;
        ApplicationContext current = mapping.owner();
        while (current != null) {
            if (current instanceof ConfigurableApplicationContext configurable) {
                ConfigurableListableBeanFactory beanFactory = configurable.getBeanFactory();
                List<String> matching = new ArrayList<>();
                for (String name : beanFactory.getBeanNamesForType(handlerMethod.getBeanType(), false, false)) {
                    if (!beanFactory.containsBeanDefinition(name) && !beanFactory.containsSingleton(name)) continue;
                    if (handlerName != null ? registeredAs(beanFactory, name, handlerName)
                            : beanFactory.containsSingleton(name) && beanFactory.getSingleton(name) == handler) {
                        matching.add(name);
                    }
                }
                if (!matching.isEmpty()) {
                    if (matching.size() != 1) return null;
                    String contextId = MvcContextInventory.contextScope(mapping.inventory(), current);
                    return new HandlerBeanRegistration(handlerName == null ? matching.get(0) : handlerName,
                            matching.get(0), contextId);
                }
            }
            current = current.getParent();
        }
        return null;
    }

    private boolean registeredAs(ConfigurableListableBeanFactory beanFactory, String canonicalName, String name) {
        if (canonicalName.equals(name)) return true;
        for (String alias : beanFactory.getAliases(canonicalName)) {
            if (name.equals(alias)) return true;
        }
        return false;
    }

    private String codeLocation(Method method) {
        return method.getDeclaringClass().getName() + "#" + method.getName()
                + java.lang.invoke.MethodType.methodType(method.getReturnType(), method.getParameterTypes()).descriptorString();
    }

    private record OwnedMapping(MvcContextInventory.Inventory inventory, ApplicationContext owner,
                                String contextId, String mappingName,
                                RequestMappingHandlerMapping mapping) {
    }

    private record HandlerBeanRegistration(String handlerName, String registrationName, String contextId) {
    }

    private record ResolverMetadata(String name, ViewResolver bean, String prefix, String suffix,
                                    String ownerContextId) {
    }

    private record ResolverScan(List<ResolverMetadata> resolvers, List<AdapterDiagnostic> diagnostics) {
        private ResolverScan {
            resolvers = List.copyOf(resolvers);
            diagnostics = List.copyOf(diagnostics);
        }

        private boolean partial() {
            return !diagnostics.isEmpty();
        }
    }

    private static final class FactDraft {
        private final String id;
        private final String type;
        private final String subjectKey;
        private final Map<String, String> attributes;
        private final Set<String> evidenceIds = new TreeSet<>();

        private FactDraft(String id, String type, String subjectKey, Map<String, String> attributes) {
            this.id = id;
            this.type = type;
            this.subjectKey = subjectKey;
            this.attributes = new TreeMap<>(attributes);
        }

        private void merge(Map<String, String> incoming) {
            incoming.forEach((key, value) -> {
                String existing = attributes.get(key);
                if (existing == null || existing.equals(value)) {
                    attributes.put(key, value);
                } else if (MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE.equals(key)
                        || MapInBootConstants.FactAttribute.OWNER_CONFIDENCE.equals(key)) {
                    attributes.put(key, "UNKNOWN");
                } else {
                    throw new IllegalStateException("충돌하는 MVC 구조 Fact 속성");
                }
            });
        }

        private Set<String> evidenceIds() {
            return evidenceIds;
        }

        private Fact toFact() {
            return new Fact(id, type, subjectKey, attributes, List.copyOf(evidenceIds));
        }
    }

    private String mvcPathPatternSettings(RequestMappingInfo mapping) {
        PathPatternsRequestCondition condition = mapping.getPathPatternsCondition();
        if (condition == null || condition.getPatterns().isEmpty()) {
            return "UNKNOWN";
        }

        boolean nonDefault = false;
        for (PathPattern pattern : condition.getPatterns()) {
            PathPatternValues actual = pathPatternValues(pattern);
            if (actual == null) {
                return "UNKNOWN";
            }
            PathPatternValues defaults;
            try {
                PathPattern defaultPattern = PathPatternParser.defaultInstance.parse(pattern.getPatternString());
                defaults = pathPatternValues(defaultPattern);
            } catch (RuntimeException exception) {
                return "UNKNOWN";
            }
            if (defaults == null) {
                return "UNKNOWN";
            }
            if (!actual.equals(defaults)) {
                nonDefault = true;
            }
        }
        return nonDefault ? "NON_DEFAULT" : "DEFAULT";
    }

    private PathPatternValues pathPatternValues(PathPattern pattern) {
        Boolean caseSensitive = readField(pattern, "caseSensitive", Boolean.class);
        PathContainer.Options options = readField(pattern, "pathOptions", PathContainer.Options.class);
        if (caseSensitive == null || options == null) {
            return null;
        }
        return new PathPatternValues(caseSensitive, options.separator(), options.shouldDecodeAndParseSegments());
    }

    private <T> T readField(Object target, String name, Class<T> type) {
        if (target == null) {
            return null;
        }
        try {
            Field field = target.getClass().getDeclaredField(name);
            if (!field.trySetAccessible()) {
                return null;
            }
            Object value = field.get(target);
            return type.isInstance(value) ? type.cast(value) : null;
        } catch (ReflectiveOperationException | SecurityException exception) {
            return null;
        }
    }

    private Map<String, String> conditions(RequestMappingInfo mapping) {
        Map<String, String> conditions = new TreeMap<>();
        addCondition(conditions, "params", mapping.getParamsCondition().getExpressions().stream()
                .map(Object::toString).sorted().toList());
        addCondition(conditions, "headers", mapping.getHeadersCondition().getExpressions().stream()
                .map(Object::toString).sorted().toList());
        addCondition(conditions, "consumes", mapping.getConsumesCondition().getExpressions().stream()
                .map(Object::toString).sorted().toList());
        addCondition(conditions, "produces", mapping.getProducesCondition().getExpressions().stream()
                .map(Object::toString).sorted().toList());
        if (mapping.getVersionCondition() != null && !isBlank(mapping.getVersionCondition().getVersion())) {
            conditions.put("version", mapping.getVersionCondition().getVersion());
        }
        return conditions;
    }

    private void addCondition(Map<String, String> conditions, String name, List<String> values) {
        if (!values.isEmpty()) {
            conditions.put(name, String.join(",", values));
        }
    }

    private String handler(HandlerMethod handlerMethod) {
        if (handlerMethod == null || handlerMethod.getBeanType() == null || handlerMethod.getMethod() == null) {
            return null;
        }
        Method method = handlerMethod.getMethod();
        return HandlerSignature.format(handlerMethod.getBeanType().getName(), method.getName(),
                java.util.Arrays.asList(method.getParameterTypes()).stream().map(Class::getName).toList());
    }


    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private record PathPatternValues(boolean caseSensitive, char separator, boolean decodeAndParseSegments) {
    }
}
