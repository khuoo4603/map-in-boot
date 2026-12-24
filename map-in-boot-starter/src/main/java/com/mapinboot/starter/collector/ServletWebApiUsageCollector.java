package com.mapinboot.starter.collector;

import com.mapinboot.core.analysis.bytecode.ClassBytecodeScanner;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.graph.StableIdGenerator;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.lang.invoke.MethodType;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.springframework.context.ApplicationContext;
import org.springframework.web.context.WebApplicationContext;

// 등록된 Host Class의 Servlet API 선언·호출 증거 수집
final class ServletWebApiUsageCollector {
    private static final String SERVLET_REQUEST = "jakarta/servlet/ServletRequest";
    private static final String HTTP_SERVLET_REQUEST = "jakarta/servlet/http/HttpServletRequest";
    private static final String SERVLET_CONTEXT = "jakarta/servlet/ServletContext";
    private static final String HTTP_SESSION = "jakarta/servlet/http/HttpSession";
    private static final String REQUEST_DISPATCHER = "jakarta/servlet/RequestDispatcher";
    private static final String HTTP_SERVLET_RESPONSE = "jakarta/servlet/http/HttpServletResponse";
    private static final String FILTER_CHAIN = "jakarta/servlet/FilterChain";
    private final StableIdGenerator idGenerator = new StableIdGenerator();

    Result collect(String serviceId, String adapterId, ApplicationContext applicationContext,
                   List<Fact> registrationFacts) {
        if (!(applicationContext instanceof WebApplicationContext webContext)) return Result.empty();
        try {
            if (webContext.getServletContext() == null) return Result.empty();
        } catch (RuntimeException exception) {
            return new Result(List.of(), List.of(),
                    List.of(diagnostic(adapterId, "ServletContext 사용 범위 조회 실패")), true);
        }

        List<Fact> facts = new ArrayList<>();
        List<Evidence> evidence = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        MvcContextInventory.Inventory inventory = MvcContextInventory.find(applicationContext);
        boolean partial = false;
        Set<Class<?>> scannedTypes = Collections.newSetFromMap(new IdentityHashMap<>());
        Map<ApplicationContext, Map<String, Class<?>>> typesByOwner = new IdentityHashMap<>();
        Map<ApplicationContext, Set<String>> failedTypesByOwner = new IdentityHashMap<>();
        List<Fact> registrations = registrationFacts.stream()
                .filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type()))
                .filter(fact -> scannableRegistration(fact.attributes()))
                .sorted(Comparator.comparing(Fact::subjectKey)).toList();

        for (Fact registration : registrations) {
            String typeName = registration.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE);
            if (typeName == null || typeName.isBlank() || "UNKNOWN".equals(typeName)
                    || typeName.startsWith("java.") || typeName.startsWith("jakarta.")
                    || typeName.startsWith("javax.") || typeName.startsWith("org.springframework.")
                    || typeName.startsWith("org.apache.") || sdkType(typeName)
                    || typeName.contains("$$Lambda$") || typeName.contains("$$SpringCGLIB$$")
                    || typeName.contains("$Proxy")) continue;
            String ownerContextId = registration.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID);
            ApplicationContext owner = ownerContext(inventory, applicationContext, ownerContextId);
            if (owner == null) {
                partial = true;
                diagnostics.add(diagnostic(adapterId, "Host Class 소유 Context 확인 불가"));
                continue;
            }
            Set<String> failedTypes = failedTypesByOwner.computeIfAbsent(owner, ignored -> new TreeSet<>());
            if (failedTypes.contains(typeName)) continue;
            Map<String, Class<?>> resolvedTypes = typesByOwner.computeIfAbsent(owner, ignored -> new HashMap<>());
            Class<?> type = resolvedTypes.get(typeName);
            if (type == null) {
                try {
                    type = Class.forName(typeName, false, owner.getClassLoader());
                    resolvedTypes.put(typeName, type);
                } catch (ClassNotFoundException | LinkageError | SecurityException exception) {
                    failedTypes.add(typeName);
                    partial = true;
                    diagnostics.add(diagnostic(adapterId, "Host Class 메타데이터 조회 불가"));
                    continue;
                }
            }
            if (!scannedTypes.add(type)) continue;
            try {
                addParameterDeclarations(serviceId, type, facts, evidence);
                ClassBytecodeScanner.DetailedScanResult scan = ClassBytecodeScanner.scanDetailed(type);
                if (scan.diagnostic() != null) {
                    partial = true;
                    diagnostics.add(diagnostic(adapterId, "Host Class bytecode 조회 불가"));
                    continue;
                }
                for (ClassBytecodeScanner.CallSite call : scan.calls()) {
                    WebCall webCall = classify(call);
                    if (webCall != null) addCallFact(serviceId, call, webCall, facts, evidence);
                }
            } catch (LinkageError | SecurityException exception) {
                partial = true;
                diagnostics.add(diagnostic(adapterId, "Host Class 메타데이터 조회 불가"));
            }
        }
        return new Result(facts, evidence, diagnostics, partial);
    }

    private ApplicationContext ownerContext(MvcContextInventory.Inventory inventory,
                                            ApplicationContext root, String ownerContextId) {
        if (ownerContextId == null || ownerContextId.isBlank()) return null;
        ApplicationContext exact = null;
        for (ApplicationContext context : inventory.contexts()) {
            if (!MvcContextInventory.contextScope(inventory, context).equals(ownerContextId)) continue;
            if (exact != null) return null;
            exact = context;
        }
        if (exact != null) return exact;
        if (RuntimeData.contextScope(root).equals(ownerContextId)) return root;
        ApplicationContext matching = null;
        for (ApplicationContext context : inventory.contexts()) {
            if (!RuntimeData.contextScope(context).equals(ownerContextId)) continue;
            if (matching != null) return null;
            matching = context;
        }
        return matching;
    }

    private boolean sdkType(String typeName) {
        return typeName.startsWith("com.mapinboot.starter.autoconfigure.")
                || typeName.startsWith("com.mapinboot.starter.bootstrap.")
                || typeName.startsWith("com.mapinboot.starter.collector.")
                || typeName.startsWith("com.mapinboot.starter.snapshot.")
                || typeName.startsWith("com.mapinboot.starter.web.")
                || typeName.startsWith("com.mapinboot.security.")
                || typeName.startsWith("com.mapinboot.core.");
    }

    private boolean scannableRegistration(Map<String, String> attributes) {
        String kind = attributes.get(MapInBootConstants.FactAttribute.OBJECT_KIND);
        if (MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(kind)) {
            return "APPLICATION".equals(attributes.get(
                    MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND));
        }
        return MapInBootConstants.FrameworkObjectKind.SERVLET_REGISTRATION.equals(kind)
                || MapInBootConstants.FrameworkObjectKind.FILTER_REGISTRATION.equals(kind);
    }

    private void addParameterDeclarations(String serviceId, Class<?> type,
                                          List<Fact> facts, List<Evidence> evidence) {
        List<Method> methods = java.util.Arrays.stream(type.getDeclaredMethods())
                .filter(method -> !method.isSynthetic() && !method.isBridge())
                .sorted(Comparator.comparing(this::methodKey)).toList();
        for (Method method : methods) {
            String descriptor = MethodType.methodType(method.getReturnType(), method.getParameterTypes())
                    .descriptorString();
            Class<?>[] parameters = method.getParameterTypes();
            for (int index = 0; index < parameters.length; index++) {
                Class<?> parameter = parameters[index];
                String objectKind = requestType(parameter) ? MapInBootConstants.FrameworkObjectKind.REQUEST_TYPE
                        : responseType(parameter) ? MapInBootConstants.FrameworkObjectKind.RESPONSE_TYPE
                        : HttpSession.class.isAssignableFrom(parameter)
                                ? MapInBootConstants.FrameworkObjectKind.SESSION_TYPE
                                : ServletContext.class.isAssignableFrom(parameter)
                                        ? MapInBootConstants.FrameworkObjectKind.WEB_API_USAGE : null;
                if (objectKind == null) continue;
                String subjectKey = idGenerator.structuralKey("web-api-parameter", type.getName(),
                        method.getName(), descriptor, Integer.toString(index), parameter.getName());
                Map<String, String> attributes = callAttributes(objectKind, type.getName(), method.getName(), descriptor);
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.PARAMETER_INDEX, Integer.toString(index));
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.GENERIC_TYPE, parameter.getName());
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND, "PARAMETER_DECLARATION");
                if (ServletContext.class.isAssignableFrom(parameter)) {
                    attributes.put(MapInBootConstants.FactAttribute.OPERATION, "DECLARE_SERVLET_CONTEXT_PARAMETER");
                }
                addFact(serviceId, subjectKey, attributes, EvidenceSource.DECLARATION,
                        type.getName() + "#" + method.getName() + descriptor,
                        "Servlet API 매개변수 선언", facts, evidence);
            }
        }
    }

    private String methodKey(Method method) {
        return method.getName() + MethodType.methodType(method.getReturnType(), method.getParameterTypes())
                .descriptorString();
    }

    private boolean requestType(Class<?> type) {
        return ServletRequest.class.isAssignableFrom(type) || HttpServletRequest.class.isAssignableFrom(type);
    }

    private boolean responseType(Class<?> type) {
        return ServletResponse.class.isAssignableFrom(type) || HttpServletResponse.class.isAssignableFrom(type);
    }

    private WebCall classify(ClassBytecodeScanner.CallSite call) {
        String owner = call.owner();
        String descriptor = call.descriptor();
        if (isAttributeOwner(owner)) {
            String scope = attributeScope(owner);
            if ("getAttribute".equals(call.name()) && "(Ljava/lang/String;)Ljava/lang/Object;".equals(descriptor)) {
                return new WebCall("ATTRIBUTE_READ", scope, call.argumentLiteral(0), null, "");
            }
            if ("setAttribute".equals(call.name())
                    && "(Ljava/lang/String;Ljava/lang/Object;)V".equals(descriptor)) {
                return new WebCall("ATTRIBUTE_WRITE", scope, call.argumentLiteral(0), null, "");
            }
            if ("removeAttribute".equals(call.name()) && "(Ljava/lang/String;)V".equals(descriptor)) {
                return new WebCall("ATTRIBUTE_REMOVE", scope, call.argumentLiteral(0), null, "");
            }
            if (HTTP_SESSION.equals(owner) && "invalidate".equals(call.name()) && "()V".equals(descriptor)) {
                return new WebCall("SESSION_INVALIDATE_POSSIBLE", "SESSION", null, null, "");
            }
        }
        if (HTTP_SERVLET_REQUEST.equals(owner) && "getSession".equals(call.name())) {
            if ("()Ljakarta/servlet/http/HttpSession;".equals(descriptor)) {
                return new WebCall("SESSION_ACQUIRE_CREATE_CAPABLE", "SESSION", null, null, "");
            }
            if ("(Z)Ljakarta/servlet/http/HttpSession;".equals(descriptor)) {
                String constant = call.primitiveArgumentConstant(0);
                String operation = "1".equals(constant) ? "SESSION_ACQUIRE_CREATE_CAPABLE"
                        : "0".equals(constant) ? "SESSION_ACQUIRE_NO_CREATE" : "SESSION_ACQUIRE_MODE_UNKNOWN";
                return new WebCall(operation, "SESSION", null, null, "");
            }
        }
        if ((SERVLET_REQUEST.equals(owner) || HTTP_SERVLET_REQUEST.equals(owner))
                && "getRequestDispatcher".equals(call.name())
                && "(Ljava/lang/String;)Ljakarta/servlet/RequestDispatcher;".equals(descriptor)) {
            Target target = safeTarget(call.argumentLiteral(0));
            return new WebCall("DISPATCHER_ACQUISITION", "REQUEST", null,
                    target.value(), target.status());
        }
        if (REQUEST_DISPATCHER.equals(owner)
                && "(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;)V".equals(descriptor)
                && ("forward".equals(call.name()) || "include".equals(call.name()))) {
            ClassBytecodeScanner.InvocationOrigin origin = call.receiverOrigin();
            String rawTarget = origin != null && (SERVLET_REQUEST.equals(origin.owner())
                    || HTTP_SERVLET_REQUEST.equals(origin.owner())) && "getRequestDispatcher".equals(origin.name())
                    && "(Ljava/lang/String;)Ljakarta/servlet/RequestDispatcher;".equals(origin.descriptor())
                    ? origin.argumentLiterals().get(0) : null;
            Target target = safeTarget(rawTarget);
            String status = origin == null ? "UNRESOLVED_RECEIVER"
                    : rawTarget == null ? "DYNAMIC_OR_UNRESOLVED" : target.status();
            return new WebCall("forward".equals(call.name()) ? "FORWARD_POSSIBLE" : "INCLUDE_POSSIBLE",
                    "REQUEST", null, target.value(), status);
        }
        if (HTTP_SERVLET_RESPONSE.equals(owner) && "sendRedirect".equals(call.name())
                && "(Ljava/lang/String;)V".equals(descriptor)) {
            Target target = safeTarget(call.argumentLiteral(0));
            return new WebCall("REDIRECT_POSSIBLE", "RESPONSE", null, target.value(), target.status());
        }
        if (HTTP_SERVLET_RESPONSE.equals(owner) && "sendError".equals(call.name())
                && ("(I)V".equals(descriptor) || "(ILjava/lang/String;)V".equals(descriptor))) {
            return new WebCall("ERROR_DISPATCH_POSSIBLE", "RESPONSE", null, null, "CONTAINER_MAPPING_UNKNOWN");
        }
        if (FILTER_CHAIN.equals(owner) && "doFilter".equals(call.name())
                && "(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;)V".equals(descriptor)) {
            return new WebCall("FILTER_CHAIN_CONTINUE_POSSIBLE", "REQUEST", null, null, "");
        }
        return null;
    }

    private boolean isAttributeOwner(String owner) {
        return SERVLET_REQUEST.equals(owner) || HTTP_SERVLET_REQUEST.equals(owner)
                || SERVLET_CONTEXT.equals(owner) || HTTP_SESSION.equals(owner);
    }

    private String attributeScope(String owner) {
        if (SERVLET_CONTEXT.equals(owner)) return "APPLICATION";
        if (HTTP_SESSION.equals(owner)) return "SESSION";
        return "REQUEST";
    }

    private Target safeTarget(String value) {
        if (value == null) return new Target(null, "DYNAMIC_OR_UNRESOLVED");
        try {
            URI uri = new URI(value).normalize();
            String path = uri.getPath();
            if (path == null || path.isBlank()) return new Target(null, "UNSUPPORTED_LITERAL");
            String target = uri.isAbsolute() || uri.getRawAuthority() != null
                    ? new URI(uri.getScheme(), null, uri.getHost(), uri.getPort(), path, null, null).toString()
                    : path;
            return new Target(target, uri.getRawQuery() == null && uri.getRawFragment() == null
                    ? "LITERAL" : "LITERAL_PATH_ONLY");
        } catch (URISyntaxException | IllegalArgumentException exception) {
            return new Target(null, "UNSUPPORTED_LITERAL");
        }
    }

    private void addCallFact(String serviceId, ClassBytecodeScanner.CallSite call, WebCall webCall,
                             List<Fact> facts, List<Evidence> evidence) {
        String subjectKey = idGenerator.structuralKey("web-api-call", call.codeLocation(), call.owner(),
                call.name(), call.descriptor(), Integer.toString(call.occurrence()), webCall.operation(),
                value(webCall.attributeName()), value(webCall.targetPath()));
        Map<String, String> attributes = callAttributes(MapInBootConstants.FrameworkObjectKind.WEB_API_USAGE,
                ownerClass(call.codeLocation()), methodName(call.codeLocation()), methodDescriptor(call.codeLocation()));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND, "METHOD_CALL");
        attributes.put(MapInBootConstants.FactAttribute.API_OWNER, call.owner().replace('/', '.'));
        attributes.put(MapInBootConstants.FactAttribute.API_NAME, call.name());
        attributes.put(MapInBootConstants.FactAttribute.API_DESCRIPTOR, call.descriptor());
        attributes.put(MapInBootConstants.FactAttribute.OCCURRENCE, Integer.toString(call.occurrence()));
        attributes.put(MapInBootConstants.FactAttribute.CODE_LOCATION, call.codeLocation());
        attributes.put(MapInBootConstants.FactAttribute.OPERATION, webCall.operation());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_SCOPE, webCall.attributeScope());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.CALL_CONFIDENCE, "CODE_SUPPORTED_POSSIBILITY");
        if (webCall.attributeName() != null) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME, webCall.attributeName());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS, "LITERAL");
        } else if (webCall.operation().startsWith("ATTRIBUTE_")) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS, "DYNAMIC_OR_UNRESOLVED");
        }
        if (webCall.targetPath() != null) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH, webCall.targetPath());
        }
        if (webCall.targetStatus() != null && !webCall.targetStatus().isBlank()) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS, webCall.targetStatus());
        }
        if (webCall.operation().startsWith("FILTER_CHAIN_")) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.CONTINUATION, "POSSIBLE");
        }
        addFact(serviceId, subjectKey, attributes, EvidenceSource.CODE_PATTERN, call.codeLocation(),
                "Servlet API 호출 위치 근거", facts, evidence);
    }

    private Map<String, String> callAttributes(String objectKind, String ownerClass,
                                               String memberName, String descriptor) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND, objectKind);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARING_CLASS, ownerClass);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_NAME, memberName);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_DESCRIPTOR, descriptor);
        return attributes;
    }

    private void addFact(String serviceId, String subjectKey, Map<String, String> attributes,
                         EvidenceSource source, String location, String summary,
                         List<Fact> facts, List<Evidence> evidence) {
        String evidenceId = idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, "evidence|" + subjectKey);
        facts.add(new Fact(idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, subjectKey),
                MapInBootConstants.FactType.FRAMEWORK_OBJECT, subjectKey, attributes, List.of(evidenceId)));
        evidence.add(new Evidence(evidenceId, source, location, summary));
    }

    private AdapterDiagnostic diagnostic(String adapterId, String message) {
        return new AdapterDiagnostic(adapterId, ErrorCode.ADAPTER_FAILED, message);
    }

    private String ownerClass(String codeLocation) {
        return codeLocation.substring(0, codeLocation.indexOf('#'));
    }

    private String methodName(String codeLocation) {
        int separator = codeLocation.indexOf('#') + 1;
        int descriptor = codeLocation.indexOf('(', separator);
        return codeLocation.substring(separator, descriptor);
    }

    private String methodDescriptor(String codeLocation) {
        return codeLocation.substring(codeLocation.indexOf('(', codeLocation.indexOf('#')));
    }

    private String value(String value) {
        return value == null || value.isBlank() ? "UNKNOWN" : value;
    }

    record Result(List<Fact> facts, List<Evidence> evidence, List<AdapterDiagnostic> diagnostics, boolean partial) {
        Result {
            facts = List.copyOf(facts);
            evidence = List.copyOf(evidence);
            diagnostics = List.copyOf(diagnostics);
        }

        static Result empty() {
            return new Result(List.of(), List.of(), List.of(), false);
        }
    }

    private record WebCall(String operation, String attributeScope, String attributeName,
                           String targetPath, String targetStatus) {
    }

    private record Target(String value, String status) {
    }
}
