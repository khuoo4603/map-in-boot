package com.mapinboot.starter.bootstrap;

import com.mapinboot.core.analysis.AbstractAnalysisAdapter;
import com.mapinboot.core.analysis.AnalysisProvider;
import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.analysis.model.AnalysisResult;
import com.mapinboot.core.collection.AbstractCollectorAdapter;
import com.mapinboot.core.collection.CollectionProvider;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.graph.GraphBuilder;
import com.mapinboot.core.graph.GraphFingerprintGenerator;
import com.mapinboot.core.graph.model.SecurityGraph;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureContribution;
import com.mapinboot.starter.autoconfigure.MapInBootProperties;
import com.mapinboot.starter.collector.EndpointMappingCollectorAdapter;
import com.mapinboot.starter.collector.BeanRegistrationCollectorAdapter;
import com.mapinboot.starter.collector.MvcRuntimeArchitectureCollector;
import com.mapinboot.starter.collector.ServletFilterCollectorAdapter;
import com.mapinboot.starter.collector.ServletListenerCollectorAdapter;
import com.mapinboot.starter.collector.ServletRegistrationCollectorAdapter;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterRegistration;
import jakarta.servlet.Servlet;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRegistration;
import jakarta.servlet.http.HttpServlet;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.mock.web.MockServletConfig;
import org.springframework.mock.web.MockServletContext;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.FrameworkServlet;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuntimeCollectorIntegrationTest {
    @TempDir
    Path tempDirectory;

    @Test
    void runtimeCollectorsPreserveActualMvcServletAndFilterRegistrations() {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            CollectionContext collectionContext = new CollectionContext(context, "runtime-host", "instance");
            EndpointMappingCollectorAdapter endpointCollector = context.getBean(EndpointMappingCollectorAdapter.class);
            ServletRegistrationCollectorAdapter servletCollector = context.getBean(ServletRegistrationCollectorAdapter.class);
            ServletFilterCollectorAdapter filterCollector = context.getBean(ServletFilterCollectorAdapter.class);

            CollectionResult endpoints = endpointCollector.collect(collectionContext);
            CollectionResult servlets = servletCollector.collect(collectionContext);
            CollectionResult filters = filterCollector.collect(collectionContext);
            CollectionResult repeatedEndpoints = endpointCollector.collect(collectionContext);
            List<com.mapinboot.core.evidence.Fact> endpointFacts = endpoints.facts().stream()
                    .filter(fact -> MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())).toList();

            RequestMappingHandlerMapping handlerMapping = context.getBean(RequestMappingHandlerMapping.class);
            List<Map.Entry<RequestMappingInfo, HandlerMethod>> errorMappings = handlerMapping.getHandlerMethods().entrySet().stream()
                    .filter(entry -> entry.getKey().getPatternValues().contains("/error")).toList();

            assertEquals(AnalysisStatus.READY, endpoints.status());
            assertTrue(endpointFacts.stream().allMatch(fact ->
                    "DEFAULT".equals(fact.attributes().get("mvcPathPatternSettings"))));
            assertEquals(2, errorMappings.size());
            assertTrue(errorMappings.stream().allMatch(entry -> entry.getKey().getMethodsCondition().getMethods().isEmpty()));
            assertFalse(endpointFacts.isEmpty());
            assertTrue(endpointFacts.stream().anyMatch(fact -> fact.attributes().get("path").equals("/runtime/first")));
            assertTrue(endpointFacts.stream().anyMatch(fact -> fact.attributes().get("path").equals("/runtime/second")));
            assertTrue(endpointFacts.stream().anyMatch(fact -> fact.attributes().get("path").equals("/runtime/multi")
                    && fact.attributes().get("httpMethod").equals("GET")));
            assertTrue(endpointFacts.stream().anyMatch(fact -> fact.attributes().get("path").equals("/runtime/multi")
                    && fact.attributes().get("httpMethod").equals("POST")));
            assertTrue(endpointFacts.stream().anyMatch(fact -> fact.attributes().get("path").equals("/runtime/any")
                    && fact.attributes().get("httpMethod").equals("ANY")));
            List<com.mapinboot.core.evidence.Fact> errorFacts = endpointFacts.stream()
                    .filter(fact -> fact.attributes().get("path").equals("/error")).toList();
            assertEquals(2, errorFacts.size());
            assertTrue(errorFacts.stream().allMatch(fact -> fact.attributes().get("httpMethod").equals("ANY")));
            assertTrue(errorFacts.stream().anyMatch(fact -> "text/html".equals(fact.attributes().get("produces"))));
            assertTrue(errorFacts.stream().anyMatch(fact -> !fact.attributes().containsKey("produces")));
            assertTrue(errorFacts.stream().allMatch(fact -> endpoints.evidence().stream().anyMatch(evidence ->
                    fact.evidenceIds().contains(evidence.id()) && evidence.summary().equals("등록 Endpoint: ANY /error"))));
            assertEquals(2, endpointFacts.stream()
                    .filter(fact -> fact.attributes().get("path").equals("/runtime/condition"))
                    .count());
            assertTrue(endpointFacts.stream().filter(fact -> fact.attributes().get("path").equals("/runtime/condition"))
                    .allMatch(fact -> fact.attributes().get("handler").contains("RuntimeController#")
                            && fact.attributes().containsKey("params")));
            assertEquals(2, endpointFacts.stream().filter(fact -> fact.attributes().get("path").equals("/runtime/condition"))
                    .map(fact -> fact.attributes().get("params")).distinct().count());
            assertTrue(endpointFacts.stream().allMatch(fact -> fact.attributes()
                    .get("handlerMapping").equals("requestMappingHandlerMapping")));
            assertTrue(endpointFacts.stream().anyMatch(fact -> fact.attributes().get("handler")
                    .contains("SecondaryRuntimeController#secondary")));
            assertEquals(endpoints, repeatedEndpoints);
            assertTrue(endpointFacts.stream().allMatch(fact -> endpoints.evidence().stream()
                    .anyMatch(evidence -> fact.evidenceIds().contains(evidence.id()))));

            List<com.mapinboot.core.evidence.Fact> legacyServlets = servlets.facts().stream()
                    .filter(fact -> MapInBootConstants.FactType.SERVLET_REGISTRATION.equals(fact.type())).toList();
            List<com.mapinboot.core.evidence.Fact> legacyFilters = filters.facts().stream()
                    .filter(fact -> MapInBootConstants.FactType.FILTER_REGISTRATION.equals(fact.type())).toList();
            assertTrue(legacyServlets.stream().anyMatch(fact -> fact.attributes().get("servletName").equals("dispatcherServlet")
                    && fact.attributes().get("servletKind").equals("DISPATCHER")));
            assertTrue(legacyServlets.stream().anyMatch(fact -> fact.attributes().get("servletName").equals("extraServlet")
                    && fact.attributes().get("urlPattern").equals("/extra/*")));
            assertTrue(legacyServlets.stream().anyMatch(fact -> fact.attributes().get("servletName").equals("extraServlet")
                    && fact.attributes().get("urlPattern").equals("/alternate/*")));

            assertEquals(3, legacyFilters.stream()
                    .filter(fact -> fact.attributes().get("filterClass").equals(SharedFilter.class.getName()))
                    .count());
            assertTrue(legacyFilters.stream().allMatch(fact -> fact.attributes().get("registrationKind").equals("SERVLET")));
            assertTrue(legacyFilters.stream().anyMatch(fact -> fact.attributes().get("registrationName").equals("firstFilter")
                    && fact.attributes().get("urlPatterns").contains("/runtime/*")));
            assertTrue(legacyFilters.stream().anyMatch(fact -> fact.attributes().get("registrationName").equals("secondFilter")
                    && fact.attributes().get("servletNames").contains("dispatcherServlet")));
            assertTrue(legacyFilters.stream().anyMatch(fact -> fact.attributes().get("registrationName").equals("springSecurityFilterChain")
                    && fact.attributes().get("registrationKind").equals("SERVLET")));

            CollectionReport collectionReport = new CollectionProvider().execute(
                    collectionContext, List.of(endpointCollector, servletCollector, filterCollector));
            AnalysisReport analysisReport = new AnalysisProvider().execute(
                    new AnalysisContext(collectionReport, "runtime-host"), List.of());
            SecurityGraph graph = new GraphBuilder().build("runtime-host", analysisReport);
            CollectionReport repeatedReport = new CollectionProvider().execute(
                    collectionContext, List.of(endpointCollector, servletCollector, filterCollector));
            SecurityGraph repeatedGraph = new GraphBuilder().build("runtime-host", new AnalysisProvider().execute(
                    new AnalysisContext(repeatedReport, "runtime-host"), List.of()));
            assertTrue(graph.nodes().stream().anyMatch(node -> node.type() == NodeType.ENDPOINT));
            assertTrue(graph.nodes().stream().anyMatch(node -> node.type() == NodeType.HANDLER));
            assertTrue(graph.nodes().stream().anyMatch(node -> node.type() == NodeType.SERVLET));
            assertTrue(graph.nodes().stream().anyMatch(node -> node.type() == NodeType.FILTER));
            assertTrue(graph.nodes().stream().allMatch(node -> node.evidenceIds().stream()
                    .allMatch(id -> collectionReport.evidence().stream().anyMatch(evidence -> evidence.id().equals(id)))));
            assertEquals(new GraphFingerprintGenerator().generate(graph), new GraphFingerprintGenerator().generate(repeatedGraph));
        }
    }

    @Test
    void missingWebPropertyRegistersControllersWithDefaultHostPolicy() {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            MapInBootProperties properties = context.getBean(MapInBootProperties.class);

            assertTrue(properties.isEnabled());
            assertTrue(properties.getWeb().isEnabled());
            assertEquals("HOST", properties.getWeb().getAuthMode().name());
            assertEquals("MAP_IN_BOOT_ADMIN", properties.getWeb().getRequiredRole());
            assertNotNull(context.getBean(com.mapinboot.starter.web.api.StatusController.class));
            assertNotNull(context.getBean(com.mapinboot.starter.web.api.SnapshotController.class));
        }
    }

    @Test
    void endpointAndRuntimeCollectorsIncludeInitializedDispatcherChildContextWithoutCreatingLazyMappings() {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            ServletContext servletContext = ((WebApplicationContext) context).getServletContext();
            AnnotationConfigWebApplicationContext child = new AnnotationConfigWebApplicationContext();
            child.setId("child-mvc-context");
            child.setParent(context);
            child.setServletContext(servletContext);
            child.register(ChildMvcConfiguration.class);
            child.refresh();
            String attributeName = FrameworkServlet.SERVLET_CONTEXT_PREFIX + "childDispatcher";
            servletContext.setAttribute(attributeName, child);
            try {
                ChildMvcConfiguration.lazyMappingCreations.set(0);
                CollectionContext collectionContext = collectionContext(context);
                EndpointMappingCollectorAdapter endpointCollector = context.getBean(EndpointMappingCollectorAdapter.class);
                CollectionReport report = new CollectionProvider().execute(collectionContext, List.of(endpointCollector));
                RuntimeArchitectureContribution runtime = new MvcRuntimeArchitectureCollector(context)
                        .collect("runtime-host", report);

                assertTrue(report.facts().stream()
                        .filter(fact -> MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type()))
                        .anyMatch(fact -> fact.attributes().get("path").equals("/child/actual")));
                var childHandler = runtime.components().stream()
                        .filter(component -> component.kind().equals("HANDLER_METHOD")
                                && component.attributes().get("mapping").contains("/child/actual"))
                        .findFirst().orElseThrow();
                var rootHandler = runtime.components().stream()
                        .filter(component -> component.kind().equals("HANDLER_METHOD")
                                && component.attributes().get("mapping").contains("/runtime/first"))
                        .findFirst().orElseThrow();

                assertNotEquals(rootHandler.contextId(), childHandler.contextId());
                assertFalse(childHandler.graphNodeIds().isEmpty());
                assertFalse(childHandler.evidenceIds().isEmpty());
                assertTrue(runtime.coverage().stream().anyMatch(item ->
                        item.scope().equals(childHandler.contextId())
                                && item.state() == com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.CoverageState.PRESENT));
                assertEquals(0, ChildMvcConfiguration.lazyMappingCreations.get());
            } finally {
                servletContext.removeAttribute(attributeName);
                child.close();
            }
        }
    }

    @Test
    void distinctRegisteredDispatchersWithSameContextIdAndBeanNameAreBothCollected() throws Exception {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            MockServletContext mockServletContext = new MockServletContext();
            ServletContext servletContext = registeredServletContext(mockServletContext);
            AnnotationConfigWebApplicationContext first = childContext(
                    context, servletContext, FirstCollisionMvcConfiguration.class);
            AnnotationConfigWebApplicationContext second = childContext(
                    context, servletContext, SecondCollisionMvcConfiguration.class);
            AnnotationConfigWebApplicationContext unregistered = new AnnotationConfigWebApplicationContext();
            unregistered.setId("unregistered-child-id");
            unregistered.setParent(context);
            unregistered.setServletContext(servletContext);
            unregistered.register(UnregisteredMvcConfiguration.class);
            unregistered.refresh();
            servletContext.setAttribute("unregistered-context", unregistered);
            DispatcherServlet firstDispatcher = registerDispatcher(servletContext, "firstDispatcher", first, "/first/*");
            DispatcherServlet secondDispatcher = registerDispatcher(servletContext, "secondDispatcher", second, "/second/*");
            try {
                assertNotNull(servletContext.getServletRegistration("firstDispatcher"));
                assertNotNull(servletContext.getServletRegistration("secondDispatcher"));
                assertTrue(servletContext.getAttribute(FrameworkServlet.SERVLET_CONTEXT_PREFIX + "firstDispatcher") == first);
                assertTrue(servletContext.getAttribute(FrameworkServlet.SERVLET_CONTEXT_PREFIX + "secondDispatcher") == second);
                assertEquals(first.getId(), second.getId());
                assertTrue(first.containsBean("requestMappingHandlerMapping"));
                assertTrue(second.containsBean("requestMappingHandlerMapping"));
                assertTrue(first.getBean(RequestMappingHandlerMapping.class).getHandlerMethods().keySet().stream()
                        .anyMatch(mapping -> mapping.getPatternValues().contains("/collision/first")));
                assertTrue(second.getBean(RequestMappingHandlerMapping.class).getHandlerMethods().keySet().stream()
                        .anyMatch(mapping -> mapping.getPatternValues().contains("/collision/second")));

                CollectionContext collectionContext = collectionContext(context, servletContext);
                EndpointMappingCollectorAdapter endpointCollector = context.getBean(EndpointMappingCollectorAdapter.class);
                CollectionReport report = new CollectionProvider().execute(collectionContext, List.of(endpointCollector));
                RuntimeArchitectureContribution runtime = new MvcRuntimeArchitectureCollector(collectionContext.applicationContext())
                        .collect("runtime-host", report);

                List<String> collectedPaths = report.facts().stream()
                        .filter(fact -> MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type()))
                        .map(fact -> fact.attributes().get("path")).toList();
                assertTrue(collectedPaths.contains("/collision/first"), () -> "수집 경로=" + collectedPaths);
                assertTrue(collectedPaths.contains("/collision/second"), () -> "수집 경로=" + collectedPaths);
                assertFalse(collectedPaths.contains("/collision/unregistered"), () -> "수집 경로=" + collectedPaths);
                var handlers = runtime.components().stream()
                        .filter(component -> component.kind().equals("HANDLER_METHOD")
                                && (component.attributes().get("mapping").contains("/collision/first")
                                        || component.attributes().get("mapping").contains("/collision/second")))
                        .toList();
                assertEquals(2, handlers.size(), () -> "MVC 구성=" + runtime.components().stream()
                        .map(component -> component.kind() + ":" + component.beanName() + ":" + component.attributes())
                        .toList());
                assertEquals(2, handlers.stream().map(component -> component.contextId()).distinct().count());
                assertTrue(handlers.stream().allMatch(component -> !component.graphNodeIds().isEmpty()
                        && !component.evidenceIds().isEmpty()));
                assertTrue(handlers.stream().flatMap(component -> component.evidenceIds().stream())
                        .allMatch(id -> runtime.evidence().stream().anyMatch(item -> item.id().equals(id))));
            } finally {
                firstDispatcher.destroy();
                secondDispatcher.destroy();
                servletContext.removeAttribute("unregistered-context");
                unregistered.close();
                first.close();
                second.close();
            }
        }
    }

    @Test
    void sameChildContextRegisteredByTwoDispatchersIsCollectedOnceWithStableOwner() throws Exception {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            ServletContext servletContext = registeredServletContext(new MockServletContext());
            AnnotationConfigWebApplicationContext shared = childContext(
                    context, servletContext, FirstCollisionMvcConfiguration.class);
            DispatcherServlet laterName = registerDispatcher(servletContext, "zDispatcher", shared, "/z/*");
            DispatcherServlet earlierName = registerDispatcher(servletContext, "aDispatcher", shared, "/a/*");
            try {
                CollectionContext collectionContext = collectionContext(context, servletContext);
                EndpointMappingCollectorAdapter endpointCollector = context.getBean(EndpointMappingCollectorAdapter.class);
                CollectionReport report = new CollectionProvider().execute(collectionContext, List.of(endpointCollector));
                CollectionResult beans = new BeanRegistrationCollectorAdapter().collect(collectionContext);
                CollectionResult repeatedBeans = new BeanRegistrationCollectorAdapter().collect(collectionContext);
                CollectionReport repeatedReport = new CollectionProvider().execute(
                        collectionContext, List.of(endpointCollector));
                RuntimeArchitectureContribution runtime = new MvcRuntimeArchitectureCollector(
                        collectionContext.applicationContext()).collect("runtime-host", report);
                RuntimeArchitectureContribution repeatedRuntime = new MvcRuntimeArchitectureCollector(
                        collectionContext.applicationContext()).collect("runtime-host", repeatedReport);

                assertEquals(report, repeatedReport);
                var beanFacts = beans.facts().stream()
                        .filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type()))
                        .filter(fact -> MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(
                                fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                        .filter(fact -> "firstCollisionController".equals(fact.attributes()
                                .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                        .toList();
                assertEquals(1, beanFacts.size());
                assertEquals(beanFacts.stream().map(fact -> fact.id()).sorted().toList(),
                        repeatedBeans.facts().stream()
                                .filter(fact -> MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(
                                        fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                                .filter(fact -> "firstCollisionController".equals(fact.attributes()
                                        .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                                .map(fact -> fact.id()).sorted().toList());
                assertEquals(1, report.facts().stream()
                        .filter(fact -> MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type()))
                        .filter(fact -> fact.attributes().get("path").equals("/collision/first")).count());
                var handlers = runtime.components().stream()
                        .filter(component -> component.kind().equals("HANDLER_METHOD")
                                && component.attributes().get("mapping").contains("/collision/first"))
                        .toList();
                assertEquals(1, handlers.size());
                assertEquals("same-child-id", handlers.get(0).contextId());
                assertFalse(handlers.get(0).graphNodeIds().isEmpty());
                assertTrue(handlers.get(0).evidenceIds().stream()
                        .allMatch(id -> runtime.evidence().stream().anyMatch(item -> item.id().equals(id))));
                assertEquals(runtime.components().stream().map(component -> component.id()).sorted().toList(),
                        repeatedRuntime.components().stream().map(component -> component.id()).sorted().toList());
            } finally {
                earlierName.destroy();
                laterName.destroy();
                shared.close();
            }
        }
    }

    private AnnotationConfigWebApplicationContext childContext(
            ConfigurableApplicationContext parent, ServletContext servletContext, Class<?> configuration) {
        AnnotationConfigWebApplicationContext child = new AnnotationConfigWebApplicationContext();
        child.setId("same-child-id");
        child.setParent(parent);
        child.setServletContext(servletContext);
        child.register(configuration);
        child.refresh();
        return child;
    }

    private DispatcherServlet registerDispatcher(
            ServletContext servletContext, String name, WebApplicationContext context, String mapping)
            throws ServletException {
        DispatcherServlet dispatcher = new DispatcherServlet(context);
        ServletRegistration.Dynamic registration = servletContext.addServlet(name, dispatcher);
        assertNotNull(registration);
        registration.addMapping(mapping);
        dispatcher.init(new MockServletConfig(servletContext, name));
        return dispatcher;
    }

    private ServletContext registeredServletContext(MockServletContext delegate) {
        Map<String, ServletRegistration> registrations = new TreeMap<>();
        return (ServletContext) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {ServletContext.class}, (proxy, method, arguments) -> {
                    if (method.getName().equals("addServlet")) {
                        String name = (String) arguments[0];
                        Servlet servlet = (Servlet) arguments[1];
                        java.util.Set<String> mappings = new java.util.TreeSet<>();
                        ServletRegistration.Dynamic registration = (ServletRegistration.Dynamic)
                                Proxy.newProxyInstance(getClass().getClassLoader(),
                                        new Class<?>[] {ServletRegistration.Dynamic.class},
                                        (registrationProxy, registrationMethod, registrationArguments) -> {
                                            return switch (registrationMethod.getName()) {
                                                case "getName" -> name;
                                                case "getClassName" -> servlet.getClass().getName();
                                                case "getMappings" -> java.util.Set.copyOf(mappings);
                                                case "addMapping" -> {
                                                    String[] values = (String[]) registrationArguments[0];
                                                    mappings.addAll(java.util.List.of(values));
                                                    yield java.util.Set.of();
                                                }
                                                case "toString" -> name;
                                                default -> null;
                                            };
                                        });
                        registrations.put(name, registration);
                        return registration;
                    }
                    if (method.getName().equals("getServletRegistration")) {
                        return registrations.get(arguments[0]);
                    }
                    if (method.getName().equals("getServletRegistrations")) {
                        return Map.copyOf(registrations);
                    }
                    return invoke(delegate, method, arguments);
                });
    }

    @Test
    void readyEndpointCollectionRunsAnalyzerThatRequiresEndpointFacts() {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            EndpointMappingCollectorAdapter endpointCollector = context.getBean(EndpointMappingCollectorAdapter.class);
            CollectionContext collectionContext = new CollectionContext(context, "runtime-host", "instance");
            CollectionReport collectionReport = new CollectionProvider().execute(collectionContext, List.of(endpointCollector));
            EndpointRequiredAnalyzer analyzer = new EndpointRequiredAnalyzer();

            AnalysisReport analysisReport = new AnalysisProvider().execute(
                    new AnalysisContext(collectionReport, "runtime-host"), List.of(analyzer));

            assertEquals(AnalysisStatus.READY, collectionReport.statusByAdapter().get(endpointCollector.id()));
            assertTrue(collectionReport.facts().stream().anyMatch(fact -> fact.attributes().get("path").equals("/runtime/multi")));
            assertEquals(1, analyzer.calls());
            assertEquals(AnalysisStatus.READY, analysisReport.statusByAdapter().get(analyzer.id()));
        }
    }

    @Test
    void partialEndpointMetadataFailurePreservesFactsAndSkipsRequiredAnalyzer() {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            EndpointMappingCollectorAdapter endpointCollector = context.getBean(EndpointMappingCollectorAdapter.class);
            CollectionContext collectionContext = failedEndpointContext(context);
            EndpointRequiredAnalyzer analyzer = new EndpointRequiredAnalyzer();

            CollectionReport collectionReport = new CollectionProvider().execute(collectionContext, List.of(endpointCollector));
            AnalysisReport analysisReport = new AnalysisProvider().execute(
                    new AnalysisContext(collectionReport, "runtime-host"), List.of(analyzer));

            assertEquals(AnalysisStatus.PARTIAL, collectionReport.statusByAdapter().get(endpointCollector.id()));
            assertTrue(collectionReport.facts().stream().anyMatch(fact -> fact.attributes().get("path").equals("/runtime/multi")));
            assertTrue(collectionReport.diagnostics().stream().anyMatch(diagnostic -> diagnostic.errorCode() == ErrorCode.ADAPTER_FAILED));
            assertEquals(0, analyzer.calls());
            assertEquals(AnalysisStatus.PARTIAL, analysisReport.statusByAdapter().get(analyzer.id()));
        }
    }

    @Test
    void servletAndFilterCollectorsKeepLaterRegistrationsAfterIndividualFailure() {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            ServletContext servletContext = ((WebApplicationContext) context).getServletContext();
            CollectionContext failedServletContext = collectionContext(context,
                    registrationFailureContext(servletContext, "getServletRegistrations", "dispatcherServlet", "getMappings"));
            CollectionContext failedFilterContext = collectionContext(context,
                    registrationFailureContext(servletContext, "getFilterRegistrations", "characterEncodingFilter", "getClassName"));
            ServletRegistrationCollectorAdapter servletCollector = context.getBean(ServletRegistrationCollectorAdapter.class);
            ServletFilterCollectorAdapter filterCollector = context.getBean(ServletFilterCollectorAdapter.class);

            CollectionResult servlets = servletCollector.collect(failedServletContext);
            CollectionResult filters = filterCollector.collect(failedFilterContext);
            CollectionResult listeners = context.getBean(ServletListenerCollectorAdapter.class)
                    .collect(failedServletContext);

            assertEquals(AnalysisStatus.PARTIAL, servlets.status());
            assertTrue(servlets.diagnostics().stream().anyMatch(diagnostic -> diagnostic.errorCode() == ErrorCode.ADAPTER_FAILED));
            assertTrue(servlets.facts().stream().anyMatch(fact -> MapInBootConstants.FactType.SERVLET_REGISTRATION.equals(fact.type())
                    && fact.attributes().get("servletName").equals("extraServlet")));
            assertEquals(AnalysisStatus.PARTIAL, filters.status());
            assertTrue(filters.diagnostics().stream().anyMatch(diagnostic -> diagnostic.errorCode() == ErrorCode.ADAPTER_FAILED));
            assertTrue(filters.facts().stream().anyMatch(fact -> MapInBootConstants.FactType.FILTER_REGISTRATION.equals(fact.type())
                    && fact.attributes().get("registrationName").equals("secondFilter")));
            com.mapinboot.core.evidence.Fact secondFilter = filters.facts().stream()
                    .filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type()))
                    .filter(fact -> MapInBootConstants.FrameworkObjectKind.FILTER_REGISTRATION.equals(
                            fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                    .filter(fact -> "secondFilter".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                    .findFirst().orElseThrow();
            assertEquals("UNKNOWN", secondFilter.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER));
            assertEquals("UNKNOWN", secondFilter.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.DISPATCHER_TYPES));
            assertEquals(AnalysisStatus.UNKNOWN, listeners.status());
            assertTrue(listeners.diagnostics().stream().anyMatch(diagnostic ->
                    diagnostic.summary().contains("목록 미제공")));
        }
    }

    @Test
    void registrationListLookupFailureIsUnknown() {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            ServletContext servletContext = ((WebApplicationContext) context).getServletContext();
            ServletRegistrationCollectorAdapter servletCollector = context.getBean(ServletRegistrationCollectorAdapter.class);
            ServletFilterCollectorAdapter filterCollector = context.getBean(ServletFilterCollectorAdapter.class);

            CollectionResult servlets = servletCollector.collect(collectionContext(context,
                    listFailureContext(servletContext, "getServletRegistrations")));
            CollectionResult filters = filterCollector.collect(collectionContext(context,
                    listFailureContext(servletContext, "getFilterRegistrations")));

            assertEquals(AnalysisStatus.UNKNOWN, servlets.status());
            assertEquals(AnalysisStatus.UNKNOWN, filters.status());
            assertTrue(servlets.facts().isEmpty());
            assertTrue(filters.facts().isEmpty());
        }
    }

    @Test
    void providerPreservesEndpointFactsWhenAnotherCollectorFails() {
        try (ConfigurableApplicationContext context = webContext(Map.of())) {
            EndpointMappingCollectorAdapter endpointCollector = context.getBean(EndpointMappingCollectorAdapter.class);
            AbstractCollectorAdapter failingCollector = new AbstractCollectorAdapter("failing-collector", "실패 수집기", java.util.Set.of()) {
                @Override
                public CollectionResult collect(CollectionContext ignored) {
                    throw new MapInBootException(ErrorCode.INVALID_STATE, "테스트 실패");
                }
            };

            CollectionReport report = new CollectionProvider().execute(collectionContext(context), List.of(endpointCollector, failingCollector));

            assertTrue(report.facts().stream()
                    .filter(fact -> MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type()))
                    .anyMatch(fact -> fact.attributes().get("path").equals("/runtime/multi")));
            assertEquals(AnalysisStatus.UNKNOWN, report.statusByAdapter().get(failingCollector.id()));
        }
    }

    @Test
    void runtimeAutoConfigurationRunsOnceKeepsCustomAdaptersAndRemainsActiveWhenWebIsDisabled() {
        try (ConfigurableApplicationContext context = webContext(Map.of("mapinboot.web.enabled", "false"))) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            CountingCollector collector = context.getBean(CountingCollector.class);
            CountingAnalyzer analyzer = context.getBean(CountingAnalyzer.class);

            await(() -> bootstrap.analysisReport() != null || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertEquals(1, collector.calls());
            assertEquals(1, analyzer.calls());
            assertNotNull(context.getBean(EndpointMappingCollectorAdapter.class));
            assertNotNull(context.getBean(ServletRegistrationCollectorAdapter.class));
            assertNotNull(context.getBean(ServletFilterCollectorAdapter.class));
            assertFalse(context.getBean(MapInBootProperties.class).getWeb().isEnabled());
            assertTrue(context.getBeansOfType(com.mapinboot.starter.web.api.StatusController.class).isEmpty());
            assertTrue(context.getBeansOfType(com.mapinboot.starter.web.api.SnapshotController.class).isEmpty());
        }

        Path starterOnlyDirectory = tempDirectory.resolve("starter-only");
        Map<String, Object> starterOnlyProperties = Map.of(
                "test.analyzer", "false",
                "mapinboot.snapshot.directory", starterOnlyDirectory.toString());
        String starterOnlySnapshotId;
        try (ConfigurableApplicationContext starterOnly = context(
                RuntimeHost.class, WebApplicationType.SERVLET, starterOnlyProperties)) {
            MapInBootBootstrap bootstrap = starterOnly.getBean(MapInBootBootstrap.class);
            await(() -> bootstrap.persistedSnapshot() != null || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertNotNull(bootstrap.collectionReport());
            assertNotNull(bootstrap.analysisReport());
            assertEquals(Map.of(MapInBootConstants.AdapterId.STARTER_MVC_BOUNDARY, AnalysisStatus.READY,
                            MapInBootConstants.AdapterId.STARTER_SCOPE_LIFECYCLE, AnalysisStatus.READY,
                            MapInBootConstants.AdapterId.STARTER_BEAN_DEPENDENCY, AnalysisStatus.READY,
                            MapInBootConstants.AdapterId.STARTER_SERVLET_STRUCTURE, AnalysisStatus.READY),
                    bootstrap.analysisReport().statusByAdapter());
            assertNotNull(bootstrap.snapshot());
            assertNotNull(bootstrap.persistedSnapshot());
            starterOnlySnapshotId = bootstrap.persistedSnapshot().snapshotId();
        }

        try (ConfigurableApplicationContext restarted = context(
                RuntimeHost.class, WebApplicationType.SERVLET, starterOnlyProperties)) {
            MapInBootBootstrap bootstrap = restarted.getBean(MapInBootBootstrap.class);
            await(() -> bootstrap.persistedSnapshot() != null || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertEquals(starterOnlySnapshotId, bootstrap.persistedSnapshot().snapshotId());
        }
    }

    @Test
    void hostHttpRemainsAvailableWhenSdkAnalysisFails() throws Exception {
        try (ConfigurableApplicationContext context = webContext(Map.of(
                "test.analysis.failure", "true"))) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            await(() -> bootstrap.failure() != null);

            int port = ((ServletWebServerApplicationContext) context).getWebServer().getPort();
            HttpURLConnection connection = (HttpURLConnection) URI.create(
                    "http://127.0.0.1:" + port + "/runtime/first").toURL().openConnection();
            connection.setConnectTimeout(2000);
            connection.setReadTimeout(2000);
            assertEquals(200, connection.getResponseCode());
            assertEquals("ok", new String(connection.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
            connection.disconnect();
        }
    }

    @Test
    void disabledStarterDoesNotCreateRuntimeCollectorsOrBootstrap() {
        try (ConfigurableApplicationContext context = webContext(Map.of("mapinboot.enabled", "false"))) {
            assertTrue(context.getBeansOfType(EndpointMappingCollectorAdapter.class).isEmpty());
            assertTrue(context.getBeansOfType(ServletRegistrationCollectorAdapter.class).isEmpty());
            assertTrue(context.getBeansOfType(ServletFilterCollectorAdapter.class).isEmpty());
            assertTrue(context.getBeansOfType(MapInBootBootstrap.class).isEmpty());
            assertFalse(context.containsBean("mapInBootExecutor"));
        }
    }

    @Test
    void nonWebHostStartsWithoutServletCollectors() {
        try (ConfigurableApplicationContext context = context(NonWebHost.class, WebApplicationType.NONE, Map.of())) {
            assertTrue(context.getBeansOfType(EndpointMappingCollectorAdapter.class).isEmpty());
            assertTrue(context.getBeansOfType(ServletRegistrationCollectorAdapter.class).isEmpty());
            assertTrue(context.getBeansOfType(ServletFilterCollectorAdapter.class).isEmpty());
        }
    }

    @Test
    void servletHostWithoutMvcStartsWithServletCollectorsOnly() throws Exception {
        try (FilteredClassLoader filtered = new FilteredClassLoader("org.springframework.web.servlet")) {
            SpringApplication application = new SpringApplication(
                    new DefaultResourceLoader(filtered), ServletOnlyHost.class);
            application.setWebApplicationType(WebApplicationType.SERVLET);
            application.setDefaultProperties(Map.ofEntries(
                    Map.entry("spring.application.name", "servlet-only-host"),
                    Map.entry("server.port", "0"),
                    Map.entry("spring.main.banner-mode", "off"),
                    Map.entry("mapinboot.snapshot.directory", tempDirectory.resolve("servlet-only").toString()),
                    Map.entry("logging.level.root", "OFF")));

            try (ConfigurableApplicationContext context = application.run()) {
                assertTrue(context.getBeansOfType(EndpointMappingCollectorAdapter.class).isEmpty());
                assertNotNull(context.getBean(ServletRegistrationCollectorAdapter.class));
                assertNotNull(context.getBean(ServletFilterCollectorAdapter.class));
                MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
                await(() -> bootstrap.analysisReport() != null || bootstrap.failure() != null);
                assertNull(bootstrap.failure());
            }
        }
    }

    private ConfigurableApplicationContext webContext(Map<String, Object> properties) {
        return context(RuntimeHost.class, WebApplicationType.SERVLET, properties);
    }

    private CollectionContext collectionContext(ConfigurableApplicationContext context) {
        return new CollectionContext(context, "runtime-host", "instance");
    }

    private CollectionContext collectionContext(ConfigurableApplicationContext context, ServletContext servletContext) {
        WebApplicationContext decorated = (WebApplicationContext) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {WebApplicationContext.class}, (proxy, method, arguments) -> {
                    if (method.getName().equals("getServletContext")) {
                        return servletContext;
                    }
                    return invoke(context, method, arguments);
                });
        return new CollectionContext(decorated, "runtime-host", "instance");
    }

    private CollectionContext failedEndpointContext(ConfigurableApplicationContext context) {
        context.getBeanFactory().registerSingleton("failingHandlerMapping", new FailingHandlerMapping());
        return new CollectionContext(context, "runtime-host", "instance");
    }

    private ServletContext registrationFailureContext(
            ServletContext servletContext, String registrationsMethod, String registrationName, String failingMethod) {
        return (ServletContext) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {ServletContext.class},
                (proxy, method, arguments) -> {
                    if (!method.getName().equals(registrationsMethod)) {
                        return invoke(servletContext, method, arguments);
                    }
                    Map<?, ?> source = (Map<?, ?>) invoke(servletContext, method, arguments);
                    Map<String, Object> registrations = new TreeMap<>();
                    source.forEach((name, value) -> registrations.put((String) name, value));
                    Object registration = registrations.get(registrationName);
                    Class<?> type = registrationsMethod.equals("getServletRegistrations")
                            ? ServletRegistration.class : FilterRegistration.class;
                    registrations.put(registrationName, Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {type},
                            (registrationProxy, registrationMethod, registrationArguments) -> {
                                if (registrationMethod.getName().equals(failingMethod)) {
                                    throw new IllegalStateException("등록 메타데이터 접근 실패");
                                }
                                return invoke(registration, registrationMethod, registrationArguments);
                            }));
                    return registrations;
                });
    }

    private ServletContext listFailureContext(ServletContext servletContext, String failingMethod) {
        return (ServletContext) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {ServletContext.class},
                (proxy, method, arguments) -> {
                    if (method.getName().equals(failingMethod)) {
                        throw new IllegalStateException("등록 목록 접근 실패");
                    }
                    return invoke(servletContext, method, arguments);
                });
    }

    private Object invoke(Object target, Method method, Object[] arguments) throws Throwable {
        try {
            return method.invoke(target, arguments);
        } catch (InvocationTargetException exception) {
            throw exception.getCause();
        }
    }

    private ConfigurableApplicationContext context(
            Class<?> source, WebApplicationType type, Map<String, Object> properties) {
        SpringApplication application = new SpringApplication(source);
        application.setWebApplicationType(type);
        application.setDefaultProperties(merge(Map.ofEntries(
                Map.entry("spring.application.name", "runtime-host"),
                Map.entry("server.port", "0"),
                Map.entry("spring.main.banner-mode", "off"),
                Map.entry("mapinboot.snapshot.directory", tempDirectory.resolve("runtime-" + System.nanoTime()).toString()),
                Map.entry("logging.level.root", "OFF")), properties));
        return application.run();
    }

    private Map<String, Object> merge(Map<String, Object> defaults, Map<String, Object> properties) {
        java.util.LinkedHashMap<String, Object> merged = new java.util.LinkedHashMap<>(defaults);
        merged.putAll(properties);
        return merged;
    }

    private void await(Check check) {
        long deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        while (!check.done() && System.nanoTime() < deadline) {
            Thread.onSpinWait();
        }
        assertTrue(check.done(), "비동기 분석 결과가 제한 시간 안에 생성되어야 함");
    }

    @FunctionalInterface
    private interface Check {
        boolean done();
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    static class ChildMvcConfiguration {
        private static final AtomicInteger lazyMappingCreations = new AtomicInteger();

        @Bean
        ChildMvcController childMvcController() {
            return new ChildMvcController();
        }

        @Bean
        @Lazy
        RequestMappingHandlerMapping lazyRequestMappingHandlerMapping() {
            lazyMappingCreations.incrementAndGet();
            return new RequestMappingHandlerMapping();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    static class FirstCollisionMvcConfiguration {
        @Bean
        FirstCollisionController firstCollisionController() {
            return new FirstCollisionController();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    static class SecondCollisionMvcConfiguration {
        @Bean
        SecondCollisionController secondCollisionController() {
            return new SecondCollisionController();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    static class UnregisteredMvcConfiguration {
        @Bean
        UnregisteredCollisionController unregisteredCollisionController() {
            return new UnregisteredCollisionController();
        }
    }

    @RestController
    static class FirstCollisionController {
        @GetMapping("/collision/first")
        String first() {
            return "first";
        }
    }

    @RestController
    static class SecondCollisionController {
        @GetMapping("/collision/second")
        String second() {
            return "second";
        }
    }

    static class UnregisteredCollisionController {
        @GetMapping("/collision/unregistered")
        String unregistered() {
            return "unregistered";
        }
    }

    @RestController
    static class ChildMvcController {
        @GetMapping("/child/actual")
        String actualEndpoint() {
            return "child";
        }
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration(exclude = {
            SecurityAutoConfiguration.class,
            SecurityFilterAutoConfiguration.class,
            UserDetailsServiceAutoConfiguration.class,
            ServletWebSecurityAutoConfiguration.class
    })
    static class RuntimeHost {
        @Bean
        RuntimeController runtimeController() {
            return new RuntimeController();
        }

        @Bean
        SecondaryRuntimeController secondaryRuntimeController() {
            return new SecondaryRuntimeController();
        }

        @Bean
        ServletRegistrationBean<HttpServlet> extraServlet() {
            ServletRegistrationBean<HttpServlet> registration = new ServletRegistrationBean<>(new ExtraServlet(), "/extra/*", "/alternate/*");
            registration.setName("extraServlet");
            return registration;
        }

        @Bean
        FilterRegistrationBean<SharedFilter> firstFilter() {
            FilterRegistrationBean<SharedFilter> registration = new FilterRegistrationBean<>(new SharedFilter());
            registration.setName("firstFilter");
            registration.addUrlPatterns("/runtime/*");
            return registration;
        }

        @Bean
        FilterRegistrationBean<SharedFilter> secondFilter() {
            FilterRegistrationBean<SharedFilter> registration = new FilterRegistrationBean<>(new SharedFilter());
            registration.setName("secondFilter");
            registration.addServletNames("dispatcherServlet");
            return registration;
        }

        @Bean
        FilterRegistrationBean<SharedFilter> springSecurityFilterChain() {
            FilterRegistrationBean<SharedFilter> registration = new FilterRegistrationBean<>(new SharedFilter());
            registration.setName("springSecurityFilterChain");
            registration.addUrlPatterns("/*");
            return registration;
        }

        @Bean
        CountingCollector countingCollector() {
            return new CountingCollector();
        }

        @Bean
        @ConditionalOnProperty(prefix = "test", name = "analyzer", havingValue = "true", matchIfMissing = true)
        CountingAnalyzer countingAnalyzer() {
            return new CountingAnalyzer();
        }

        @Bean
        @ConditionalOnProperty(name = "test.analysis.failure", havingValue = "true")
        AnalysisProvider failingAnalysisProvider() {
            return new AnalysisProvider() {
                @Override
                public AnalysisReport execute(AnalysisContext context,
                                              java.util.Collection<com.mapinboot.core.analysis.AnalysisAdapter> adapters) {
                    throw new IllegalStateException("통제된 분석 실패");
                }
            };
        }
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class NonWebHost {
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class ServletOnlyHost {
    }

    @RestController
    @RequestMapping("/runtime")
    static class RuntimeController {
        @GetMapping({"/first", "/second"})
        String multiplePaths() {
            return "ok";
        }

        @RequestMapping(path = "/multi", method = {org.springframework.web.bind.annotation.RequestMethod.GET,
                org.springframework.web.bind.annotation.RequestMethod.POST})
        String multipleMethods() {
            return "ok";
        }

        @GetMapping(value = "/condition", params = "mode=first")
        String firstCondition(@RequestParam String mode) {
            return mode;
        }

        @GetMapping(value = "/condition", params = "mode=second")
        String secondCondition(@RequestParam String mode) {
            return mode;
        }

        @RequestMapping("/any")
        String anyMethod() {
            return "ok";
        }
    }

    @RestController
    @RequestMapping("/secondary")
    static class SecondaryRuntimeController {
        @GetMapping
        String secondary() {
            return "ok";
        }
    }

    static class ExtraServlet extends HttpServlet {
    }

    static class SharedFilter implements Filter {
        @Override
        public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            chain.doFilter(request, response);
        }
    }

    static class CountingCollector extends AbstractCollectorAdapter {
        private final AtomicInteger calls = new AtomicInteger();

        CountingCollector() {
            super("counting-collector", "실행 횟수 확인용 수집기", java.util.Set.of());
        }

        @Override
        public CollectionResult collect(CollectionContext context) {
            calls.incrementAndGet();
            return new CollectionResult(id(), List.of(), List.of(), AnalysisStatus.READY, List.of());
        }

        int calls() {
            return calls.get();
        }
    }

    static class CountingAnalyzer extends AbstractAnalysisAdapter {
        private final AtomicInteger calls = new AtomicInteger();

        CountingAnalyzer() {
            super("counting-analyzer", "실행 횟수 확인용 분석기", java.util.Set.of());
        }

        @Override
        public java.util.Set<String> requiredFactTypes() {
            return java.util.Set.of();
        }

        @Override
        public AnalysisResult analyze(AnalysisContext context) {
            calls.incrementAndGet();
            return new AnalysisResult(id(), List.of(), List.of(), AnalysisStatus.READY, List.of());
        }

        int calls() {
            return calls.get();
        }
    }

    static class EndpointRequiredAnalyzer extends AbstractAnalysisAdapter {
        private final AtomicInteger calls = new AtomicInteger();

        EndpointRequiredAnalyzer() {
            super("endpoint-required-analyzer", "Endpoint 입력 분석기", java.util.Set.of());
        }

        @Override
        public java.util.Set<String> requiredFactTypes() {
            return java.util.Set.of("ENDPOINT_MAPPING");
        }

        @Override
        public AnalysisResult analyze(AnalysisContext context) {
            calls.incrementAndGet();
            return new AnalysisResult(id(), List.of(), List.of(), AnalysisStatus.READY, List.of());
        }

        int calls() {
            return calls.get();
        }
    }

    static class FailingHandlerMapping extends RequestMappingHandlerMapping {
        @Override
        public Map<RequestMappingInfo, HandlerMethod> getHandlerMethods() {
            throw new IllegalStateException("HandlerMapping 메타데이터 조회 실패");
        }
    }
}
