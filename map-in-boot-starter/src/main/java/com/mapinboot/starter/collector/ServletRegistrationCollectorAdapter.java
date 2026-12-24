package com.mapinboot.starter.collector;

import com.mapinboot.core.common.MapInBootConstants;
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
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRegistration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.springframework.web.context.WebApplicationContext;

// Servlet Container 등록 수집기
public class ServletRegistrationCollectorAdapter extends AbstractCollectorAdapter {
    private static final String DISPATCHER_SERVLET_CLASS = org.springframework.web.servlet.DispatcherServlet.class.getName();

    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public ServletRegistrationCollectorAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_SERVLET_REGISTRATION, "Servlet Container 등록 정보 수집",
                Set.of(MapInBootConstants.FactType.SERVLET_REGISTRATION,
                        MapInBootConstants.FactType.FRAMEWORK_OBJECT));
    }

    @Override
    public CollectionResult collect(CollectionContext context) {
        if (context == null || isBlank(context.serviceId())) {
            return CollectionResult.unavailable(id(), "수집 실행 문맥 또는 서비스 식별 정보 부재");
        }
        ServletContext servletContext = context.applicationContext() instanceof WebApplicationContext webApplicationContext
                ? webApplicationContext.getServletContext() : null;
        if (servletContext == null) {
            return CollectionResult.unavailable(id(), "ServletContext 미제공 환경");
        }

        List<Fact> facts = new ArrayList<>();
        List<Evidence> evidence = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        String ownerContextId = RuntimeData.contextScope(context.applicationContext());
        String contextPath = "UNKNOWN";
        try {
            contextPath = servletContext.getContextPath();
            if (contextPath == null) contextPath = "UNKNOWN";
        } catch (RuntimeException exception) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "ServletContext 경로 조회 실패"));
        }
        String contextSubjectKey = idGenerator.structuralKey("servlet-context", ownerContextId);
        Map<String, ? extends ServletRegistration> registrations;
        try {
            registrations = new TreeMap<>(servletContext.getServletRegistrations());
        } catch (RuntimeException exception) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "Servlet 등록 목록 조회 실패"));
            return new CollectionResult(id(), facts, evidence, AnalysisStatus.UNKNOWN, diagnostics);
        }

        addFrameworkFact(context.serviceId(), contextSubjectKey,
                MapInBootConstants.FrameworkObjectKind.SERVLET_CONTEXT,
                Map.of(MapInBootConstants.FrameworkObjectAttribute.CONTEXT_PATH, contextPath,
                        MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, ownerContextId,
                        MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, ownerContextId,
                        MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY, contextSubjectKey,
                        MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, "CONFIRMED"),
                EvidenceSource.RUNTIME, "servlet-context:" + ownerContextId, "실제 ServletContext", facts, evidence);

        TomcatStartupDetails startupDetails = tomcatStartupDetails(context.applicationContext(), servletContext);
        if (startupDetails.incomplete()) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                    "Tomcat Servlet 시작 조건 일부 조회 실패"));
        }
        boolean partial = !diagnostics.isEmpty();
        for (Map.Entry<String, ? extends ServletRegistration> entry : registrations.entrySet()) {
            try {
                String servletName = entry.getKey();
                ServletRegistration registration = entry.getValue();
                if (registration == null || isBlank(servletName)) {
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, "Servlet 등록 식별 정보 미확인"));
                    continue;
                }

                String className;
                try {
                    className = registration.getClassName();
                    if (isBlank(className)) className = "UNKNOWN";
                } catch (RuntimeException exception) {
                    className = "UNKNOWN";
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "Servlet 클래스 메타데이터 조회 실패"));
                }
                List<String> allMappings;
                boolean mappingsKnown = true;
                try {
                    java.util.Collection<String> values = registration.getMappings();
                    if (values == null) mappingsKnown = false;
                    allMappings = values == null ? List.of() : values.stream().filter(java.util.Objects::nonNull)
                            .sorted().toList();
                } catch (RuntimeException exception) {
                    allMappings = List.of();
                    mappingsKnown = false;
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "Servlet Mapping 메타데이터 조회 실패"));
                }

                String subjectKey = idGenerator.structuralKey("servlet-registration", context.serviceId(),
                        ownerContextId, servletName);
                Map<String, String> frameworkAttributes = new TreeMap<>();
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, ownerContextId);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, ownerContextId);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY,
                        contextSubjectKey);
                frameworkAttributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, "CONFIRMED");
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME, servletName);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.ACTUAL_REGISTRATION_NAME, servletName);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE, "SERVLET");
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE, className);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.EXPOSED_TYPE, className);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE, className);
                frameworkAttributes.put(MapInBootConstants.FactAttribute.SERVLET_CLASS, className);
                frameworkAttributes.put("servletKind", DISPATCHER_SERVLET_CLASS.equals(className)
                        ? "DISPATCHER" : "SERVLET");
                String loadOnStartup = startupDetails.values().get(servletName);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.LOAD_ON_STARTUP,
                        loadOnStartup == null ? "UNKNOWN" : loadOnStartup);
                if (loadOnStartup != null) {
                    frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.LOAD_ON_STARTUP_SOURCE,
                            "TOMCAT_WRAPPER");
                    try {
                        frameworkAttributes.put(
                                MapInBootConstants.FrameworkObjectAttribute.LOAD_ON_STARTUP_CONDITION,
                                Integer.parseInt(loadOnStartup) >= 0 ? "CONTAINER_STARTUP" : "ON_DEMAND");
                    } catch (NumberFormatException exception) {
                        frameworkAttributes.put(
                                MapInBootConstants.FrameworkObjectAttribute.LOAD_ON_STARTUP_CONDITION, "UNKNOWN");
                    }
                } else if (startupDetails.available()) {
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE,
                            "Servlet 시작 조건 Wrapper 부재: " + servletName));
                }
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.ASYNC_SUPPORTED, "UNKNOWN");
                addLifecycleCallbacks(frameworkAttributes,
                        new LifecycleCallback("INIT", "INITIALIZATION", "CONTAINER_INITIALIZATION_CONDITION"),
                        new LifecycleCallback("SERVICE", "REQUEST_HANDLING", "CONTAINER_DISPATCH_CONDITION"),
                        new LifecycleCallback("DESTROY", "DESTRUCTION", "CONTAINER_SHUTDOWN_CONDITION"));
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.MAPPING_COUNT,
                        mappingsKnown ? Integer.toString(allMappings.size()) : "UNKNOWN");
                for (int index = 0; index < allMappings.size(); index++) {
                    String pattern = allMappings.get(index);
                    frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.MAPPING_PREFIX + index,
                            pattern);
                    frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.MAPPING_KIND_PREFIX + index,
                            mappingKind(pattern));
                }
                addFrameworkFact(context.serviceId(), subjectKey,
                        MapInBootConstants.FrameworkObjectKind.SERVLET_REGISTRATION, frameworkAttributes,
                        EvidenceSource.RUNTIME, "servlet:" + servletName, "실제 Servlet 등록", facts, evidence);

                List<String> mappings = allMappings.stream().filter(pattern -> !isBlank(pattern)).toList();
                if (mappings.isEmpty()) {
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, "Legacy Servlet Mapping Fact 미확인"));
                    continue;
                }
                for (String pattern : mappings) {
                    String legacySubjectKey = "servlet|" + servletName + "|" + pattern;
                    String evidenceId = idGenerator.generate(context.serviceId(), NodeType.SERVLET,
                            "evidence|" + legacySubjectKey);
                    Map<String, String> attributes = new TreeMap<>();
                    attributes.put(MapInBootConstants.FactAttribute.SERVLET_NAME, servletName);
                    attributes.put(MapInBootConstants.FactAttribute.URL_PATTERN, pattern);
                    if (!isBlank(className)) {
                        attributes.put(MapInBootConstants.FactAttribute.SERVLET_CLASS, className);
                        attributes.put("servletKind", DISPATCHER_SERVLET_CLASS.equals(className) ? "DISPATCHER" : "SERVLET");
                    }
                    facts.add(new Fact(idGenerator.generate(context.serviceId(), NodeType.SERVLET,
                                    "fact|" + legacySubjectKey),
                            MapInBootConstants.FactType.SERVLET_REGISTRATION, legacySubjectKey, attributes,
                            List.of(evidenceId)));
                    evidence.add(new Evidence(evidenceId, EvidenceSource.RUNTIME, "servlet:" + servletName,
                            "Servlet 등록: " + servletName));
                }
            } catch (RuntimeException exception) {
                partial = true;
                diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "Servlet 등록 항목 처리 실패"));
            }
        }
        ServletWebApiUsageCollector.Result webUsage = new ServletWebApiUsageCollector()
                .collect(context.serviceId(), id(), context.applicationContext(), facts);
        facts.addAll(webUsage.facts());
        evidence.addAll(webUsage.evidence());
        diagnostics.addAll(webUsage.diagnostics());
        partial |= webUsage.partial();
        return new CollectionResult(id(), facts, evidence,
                partial ? AnalysisStatus.PARTIAL : AnalysisStatus.READY, diagnostics);
    }

    private String mappingKind(String pattern) {
        if (pattern.isEmpty()) return "EMPTY";
        if ("/".equals(pattern)) return "DEFAULT";
        if (pattern.startsWith("*.") && pattern.indexOf('/') < 0) return "EXTENSION";
        if (pattern.endsWith("/*")) return "PATH";
        if (pattern.startsWith("/") && pattern.indexOf('*') < 0) return "EXACT";
        return "UNKNOWN";
    }

    private TomcatStartupDetails tomcatStartupDetails(
            org.springframework.context.ApplicationContext applicationContext, ServletContext servletContext) {
        Object tomcatContext;
        try {
            tomcatContext = ServletContainerMetadata.findTomcatContext(applicationContext, servletContext);
        } catch (ReflectiveOperationException | RuntimeException exception) {
            return new TomcatStartupDetails(Map.of(), false, true);
        }
        if (tomcatContext == null) return new TomcatStartupDetails(Map.of(), false, false);

        Map<String, String> values = new TreeMap<>();
        boolean incomplete = false;
        try {
            Object children = ServletContainerMetadata.invoke(tomcatContext, "findChildren");
            if (children == null || !children.getClass().isArray()) {
                return new TomcatStartupDetails(Map.of(), true, true);
            }
            Object[] wrappers = ServletContainerMetadata.array(children);
            for (Object wrapper : wrappers) {
                try {
                    Object name = ServletContainerMetadata.invoke(wrapper, "getName");
                    Object loadOnStartup = ServletContainerMetadata.invoke(wrapper, "getLoadOnStartup");
                    if (name instanceof String servletName && loadOnStartup instanceof Number value) {
                        values.put(servletName, Integer.toString(value.intValue()));
                    } else {
                        incomplete = true;
                    }
                } catch (ReflectiveOperationException | RuntimeException exception) {
                    incomplete = true;
                }
            }
        } catch (ReflectiveOperationException | RuntimeException exception) {
            incomplete = true;
        }
        return new TomcatStartupDetails(Map.copyOf(values), true, incomplete);
    }

    private void addLifecycleCallbacks(Map<String, String> attributes, LifecycleCallback... callbacks) {
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_COUNT,
                Integer.toString(callbacks.length));
        for (int index = 0; index < callbacks.length; index++) {
            LifecycleCallback callback = callbacks[index];
            String prefix = MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_PREFIX + index + ".";
            attributes.put(prefix + "kind", callback.kind());
            attributes.put(prefix + "lifecycleKind", callback.lifecycleKind());
            attributes.put(prefix + "managementCondition", callback.managementCondition());
            attributes.put(prefix + "executionStatus", "NOT_OBSERVED");
        }
    }

    private void addFrameworkFact(
            String serviceId,
            String subjectKey,
            String objectKind,
            Map<String, String> attributes,
            EvidenceSource source,
            String location,
            String summary,
            List<Fact> facts,
            List<Evidence> evidence) {
        Map<String, String> factAttributes = new TreeMap<>(attributes);
        factAttributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND, objectKind);
        String evidenceId = idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, "evidence|" + subjectKey);
        facts.add(new Fact(idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, subjectKey),
                MapInBootConstants.FactType.FRAMEWORK_OBJECT, subjectKey, factAttributes, List.of(evidenceId)));
        evidence.add(new Evidence(evidenceId, source, location, summary));
    }


    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private record LifecycleCallback(String kind, String lifecycleKind, String managementCondition) {
    }

    private record TomcatStartupDetails(Map<String, String> values, boolean available, boolean incomplete) {
    }
}
