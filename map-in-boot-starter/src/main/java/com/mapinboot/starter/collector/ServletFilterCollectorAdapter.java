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
import jakarta.servlet.FilterRegistration;
import jakarta.servlet.ServletContext;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.springframework.web.context.WebApplicationContext;

// Servlet Container Filter 등록 수집기
public class ServletFilterCollectorAdapter extends AbstractCollectorAdapter {
    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public ServletFilterCollectorAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_SERVLET_FILTER, "Servlet Container Filter 등록 정보 수집",
                Set.of(MapInBootConstants.FactType.FILTER_REGISTRATION,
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
        String contextSubjectKey = idGenerator.structuralKey("servlet-context", ownerContextId);
        Map<String, ? extends FilterRegistration> registrations;
        try {
            registrations = new TreeMap<>(servletContext.getFilterRegistrations());
        } catch (RuntimeException exception) {
            return new CollectionResult(id(), facts, evidence, AnalysisStatus.UNKNOWN,
                    List.of(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "Filter 등록 목록 조회 실패")));
        }

        boolean partial = false;
        TomcatFilterDetails tomcatDetails = tomcatFilterDetails(context.applicationContext(), servletContext);
        if (tomcatDetails.partial()) {
            partial = true;
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                    "Tomcat Filter mapping 메타데이터 일부 조회 실패"));
        }
        // ServletContext 등록 메타데이터만 수집하고 Filter를 새로 생성하거나 실행하지 않음
        for (Map.Entry<String, ? extends FilterRegistration> entry : registrations.entrySet()) {
            try {
                String registrationName = entry.getKey();
                FilterRegistration registration = entry.getValue();
                if (registration == null || isBlank(registrationName)) {
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, "Filter 등록 식별 정보 미확인"));
                    continue;
                }
                String filterClass = registration.getClassName();
                if (isBlank(filterClass)) {
                    filterClass = "UNKNOWN";
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE,
                            "Filter 클래스 메타데이터 미확인"));
                }
                java.util.Collection<String> urlMappings = registration.getUrlPatternMappings();
                java.util.Collection<String> servletNames = registration.getServletNameMappings();
                boolean mappingsKnown = urlMappings != null && servletNames != null;
                if (urlMappings == null || servletNames == null) {
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, "Filter Mapping 메타데이터 미확인"));
                    if (urlMappings == null) urlMappings = List.of();
                    if (servletNames == null) servletNames = List.of();
                }

                List<String> sortedUrlMappings = urlMappings.stream().filter(java.util.Objects::nonNull).sorted().toList();
                List<String> sortedServletNames = servletNames.stream().filter(java.util.Objects::nonNull).sorted().toList();
                String frameworkSubjectKey = idGenerator.structuralKey("servlet-filter-registration",
                        context.serviceId(), ownerContextId, registrationName);
                Map<String, String> frameworkAttributes = new TreeMap<>();
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, ownerContextId);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, ownerContextId);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY,
                        contextSubjectKey);
                frameworkAttributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, "CONFIRMED");
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME, registrationName);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.ACTUAL_REGISTRATION_NAME,
                        registrationName);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE, "SERVLET_FILTER");
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE, filterClass);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.EXPOSED_TYPE, filterClass);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE, filterClass);
                frameworkAttributes.put(MapInBootConstants.FactAttribute.FILTER_CLASS, filterClass);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.MAPPING_COUNT,
                        mappingsKnown ? Integer.toString(sortedUrlMappings.size() + sortedServletNames.size())
                                : "UNKNOWN");
                int mappingIndex = 0;
                for (String mapping : sortedUrlMappings) {
                    frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.MAPPING_PREFIX + mappingIndex,
                            mapping);
                    frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.MAPPING_KIND_PREFIX + mappingIndex,
                            "URL_PATTERN");
                    mappingIndex++;
                }
                for (String servletName : sortedServletNames) {
                    frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.MAPPING_PREFIX + mappingIndex,
                            servletName);
                    frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.MAPPING_KIND_PREFIX + mappingIndex,
                            "SERVLET_NAME");
                    mappingIndex++;
                }
                FilterMapDetails details = tomcatDetails.byName().get(registrationName);
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.DISPATCHER_TYPES,
                        details == null || details.dispatchers().isEmpty() || details.dispatchersIncomplete()
                                ? "UNKNOWN" : String.join(",", details.dispatchers()));
                frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER,
                        details == null || details.order() == null ? "UNKNOWN" : details.order().toString());
                if (details != null && details.order() != null) {
                    frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER_SOURCE,
                            "TOMCAT_FILTER_MAP");
                    frameworkAttributes.put(MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER_KIND,
                            "FILTER_MAPPING_REGISTRATION");
                }
                addLifecycleCallbacks(frameworkAttributes,
                        new LifecycleCallback("INIT", "INITIALIZATION", "CONTAINER_INITIALIZATION_CONDITION"),
                        new LifecycleCallback("DO_FILTER", "REQUEST_HANDLING", "CONTAINER_DISPATCH_CONDITION"),
                        new LifecycleCallback("DESTROY", "DESTRUCTION", "CONTAINER_SHUTDOWN_CONDITION"));
                addFrameworkFact(context.serviceId(), frameworkSubjectKey, frameworkAttributes,
                        "filter:" + registrationName, facts, evidence);

                String subjectKey = "filter|" + registrationName + "|" + filterClass;
                String evidenceId = idGenerator.generate(context.serviceId(), NodeType.FILTER, "evidence|" + subjectKey);
                Map<String, String> attributes = new TreeMap<>();
                attributes.put(MapInBootConstants.FactAttribute.FILTER_CLASS, filterClass);
                attributes.put(MapInBootConstants.FactAttribute.REGISTRATION_KIND, MapInBootConstants.RegistrationKind.SERVLET);
                attributes.put(MapInBootConstants.FactAttribute.REGISTRATION_NAME, registrationName);
                addMappings(attributes, MapInBootConstants.FactAttribute.URL_PATTERNS, sortedUrlMappings);
                addMappings(attributes, MapInBootConstants.FactAttribute.SERVLET_NAMES, sortedServletNames);
                facts.add(new Fact(idGenerator.generate(context.serviceId(), NodeType.FILTER, "fact|" + subjectKey),
                        MapInBootConstants.FactType.FILTER_REGISTRATION, subjectKey, attributes, List.of(evidenceId)));
                evidence.add(new Evidence(evidenceId, EvidenceSource.RUNTIME, "filter:" + registrationName,
                        "Filter 등록: " + registrationName));
            } catch (RuntimeException exception) {
                partial = true;
                diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "Filter 등록 항목 처리 실패"));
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

    private TomcatFilterDetails tomcatFilterDetails(
            org.springframework.context.ApplicationContext applicationContext, ServletContext servletContext) {
        Object tomcatContext;
        try {
            tomcatContext = ServletContainerMetadata.findTomcatContext(applicationContext, servletContext);
        } catch (ReflectiveOperationException | RuntimeException exception) {
            return new TomcatFilterDetails(Map.of(), true);
        }
        if (tomcatContext == null) return new TomcatFilterDetails(Map.of(), false);
        Map<String, MutableFilterMapDetails> byName = new TreeMap<>();
        try {
            Object filterMaps = ServletContainerMetadata.invoke(tomcatContext, "findFilterMaps");
            if (filterMaps == null || !filterMaps.getClass().isArray()) {
                return new TomcatFilterDetails(Map.of(), true);
            }
            Object[] values = ServletContainerMetadata.array(filterMaps);
            for (int index = 0; index < values.length; index++) {
                Object filterMap = values[index];
                Object rawName = ServletContainerMetadata.invoke(filterMap, "getFilterName");
                if (rawName == null || rawName.toString().isBlank()) continue;
                String name = rawName.toString();
                MutableFilterMapDetails details = byName.get(name);
                if (details == null) {
                    details = new MutableFilterMapDetails(index + 1);
                    byName.put(name, details);
                }
                details.order = Math.min(details.order, index + 1);
                List<String> dispatcherTypes = ServletContainerMetadata.strings(
                        ServletContainerMetadata.invoke(filterMap, "getDispatcherNames"));
                if (dispatcherTypes.isEmpty()) details.dispatchersIncomplete = true;
                else details.dispatchers.addAll(dispatcherTypes);
            }
        } catch (ReflectiveOperationException | RuntimeException exception) {
            return new TomcatFilterDetails(Map.of(), true);
        }
        Map<String, FilterMapDetails> result = new TreeMap<>();
        byName.forEach((name, details) -> result.put(name, new FilterMapDetails(
                List.copyOf(details.dispatchers), details.order, details.dispatchersIncomplete)));
        return new TomcatFilterDetails(result, false);
    }

    private void addFrameworkFact(String serviceId, String subjectKey, Map<String, String> attributes,
                                  String location, List<Fact> facts, List<Evidence> evidence) {
        Map<String, String> factAttributes = new TreeMap<>(attributes);
        factAttributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.FILTER_REGISTRATION);
        String evidenceId = idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, "evidence|" + subjectKey);
        facts.add(new Fact(idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, subjectKey),
                MapInBootConstants.FactType.FRAMEWORK_OBJECT, subjectKey, factAttributes, List.of(evidenceId)));
        evidence.add(new Evidence(evidenceId, EvidenceSource.RUNTIME, location, "실제 Servlet Filter 등록"));
    }

    private void addMappings(Map<String, String> attributes, String name, java.util.Collection<String> values) {
        if (values != null && !values.isEmpty()) {
            attributes.put(name, values.stream().filter(value -> !isBlank(value)).sorted().collect(java.util.stream.Collectors.joining(",")));
        }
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


    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private record LifecycleCallback(String kind, String lifecycleKind, String managementCondition) {
    }

    private record TomcatFilterDetails(Map<String, FilterMapDetails> byName, boolean partial) {
    }

    private record FilterMapDetails(List<String> dispatchers, Integer order, boolean dispatchersIncomplete) {
    }

    private static final class MutableFilterMapDetails {
        private final TreeSet<String> dispatchers = new TreeSet<>();
        private int order;
        private boolean dispatchersIncomplete;

        private MutableFilterMapDetails(int order) {
            this.order = order;
        }
    }
}
