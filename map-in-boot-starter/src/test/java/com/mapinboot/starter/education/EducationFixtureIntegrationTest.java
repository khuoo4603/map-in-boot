package com.mapinboot.starter.education;

import static com.mapinboot.starter.education.EducationFixtureConfiguration.Counters;
import static com.mapinboot.starter.education.EducationFixtureConfiguration.LifecycleBean;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.mapinboot.starter.education.EducationFixtureConfiguration.AggregateConsumer;
import com.mapinboot.starter.education.EducationFixtureConfiguration.AmbiguousDependency;
import com.mapinboot.starter.education.EducationFixtureConfiguration.ConstructorConsumer;
import com.mapinboot.starter.education.EducationFixtureConfiguration.DisconnectedBean;
import com.mapinboot.starter.education.EducationFixtureConfiguration.FactoryConsumer;
import com.mapinboot.starter.education.EducationFixtureConfiguration.FieldConsumer;
import com.mapinboot.starter.education.EducationFixtureConfiguration.FixtureDependency;
import com.mapinboot.starter.education.EducationFixtureConfiguration.ProxyContract;
import com.mapinboot.starter.education.EducationFixtureConfiguration.ProxyTarget;
import com.mapinboot.starter.education.EducationFixtureConfiguration.SetterConsumer;
import com.mapinboot.starter.education.EducationFixtureConfiguration.StereotypeBean;
import com.mapinboot.starter.education.EducationFixtureConfiguration.ViewFixtureController;
import com.mapinboot.starter.bootstrap.MapInBootBootstrap;
import com.mapinboot.core.analysis.AnalysisProvider;
import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.collection.CollectionProvider;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.graph.GraphBuilder;
import com.mapinboot.core.graph.GraphFingerprintGenerator;
import com.mapinboot.starter.analyzer.MvcBoundaryAnalysisAdapter;
import com.mapinboot.starter.analyzer.ScopeLifecycleAnalysisAdapter;
import com.mapinboot.starter.analyzer.ServletStructureAnalysisAdapter;
import com.mapinboot.starter.collector.BeanRegistrationCollectorAdapter;
import com.mapinboot.starter.collector.EndpointMappingCollectorAdapter;
import com.mapinboot.starter.collector.MvcRuntimeArchitectureCollector;
import com.mapinboot.starter.collector.ServletFilterCollectorAdapter;
import com.mapinboot.starter.collector.ServletListenerCollectorAdapter;
import com.mapinboot.starter.collector.ServletRegistrationCollectorAdapter;
import jakarta.servlet.FilterRegistration;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRegistration;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.ProxySelector;
import java.net.URI;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.aop.support.AopUtils;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.Ordered;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.FrameworkServlet;
import org.springframework.web.servlet.ModelAndView;

// 실제 컨테이너 등록과 독립 HTTP 결과 검증
class EducationFixtureIntegrationTest {
    @TempDir
    Path temporaryDirectory;

    @Test
    // SDK 결과와 분리된 Spring Bean·Servlet 컨테이너 증거 검증
    void applicationFixtureExposesContainerAndHttpOraclesWithoutSdkAnalysis() throws Exception {
        Counters.reset();
        LifecycleBean.initialized.set(0);
        LifecycleBean.destroyed.set(0);

        try (ConfigurableApplicationContext context = start()) {
            assertEquals(List.of("fixturePrimary", "fixtureSecondary"),
                    Arrays.stream(context.getBeanNamesForType(FixtureDependency.class)).sorted().toList());
            assertTrue(Arrays.asList(context.getAliases("fixturePrimary")).contains("fixturePrimaryAlias"));
            assertFalse(Arrays.asList(context.getBeanNamesForType(FixtureDependency.class))
                    .contains("fixturePrimaryAlias"));

            FixtureDependency primary = context.getBean("fixturePrimary", FixtureDependency.class);
            FixtureDependency secondary = context.getBean("fixtureSecondary", FixtureDependency.class);
            assertEquals("primary", context.getBean("fixtureConstructorConsumer", ConstructorConsumer.class)
                    .dependency().name());
            assertEquals("primary", context.getBean("fixtureFieldConsumer", FieldConsumer.class).dependency().name());
            assertEquals("primary", context.getBean("fixtureSetterConsumer", SetterConsumer.class).dependency().name());
            assertEquals(secondary, context.getBean("fixtureFactoryConsumer", FactoryConsumer.class).dependency());

            AggregateConsumer aggregate = context.getBean("fixtureAggregateConsumer", AggregateConsumer.class);
            assertEquals(List.of(primary, secondary), aggregate.dependencies());
            assertTrue(aggregate.optional().isEmpty());
            assertNull(aggregate.provider().getIfAvailable());
            assertEquals(List.of("fixtureAmbiguousOne", "fixtureAmbiguousTwo"),
                    Arrays.stream(context.getBeanNamesForType(AmbiguousDependency.class)).sorted().toList());

            var dependsOn = context.getBeanFactory().getBeanDefinition("fixtureDependsOnOnly");
            assertEquals(List.of("fixtureFoundation"), List.of(dependsOn.getDependsOn()));
            assertNotNull(context.getBean("fixtureDependsOnOnly"));
            assertEquals(0, EducationFixtureConfiguration.Beans.class
                    .getDeclaredMethod("fixtureDependsOnOnly").getParameterCount());
            assertNotNull(context.getBean("fixtureDisconnected", DisconnectedBean.class));
            assertEquals("false", context.getEnvironment().getProperty("mapinboot.enabled"));
            assertTrue(context.getBeansOfType(MapInBootBootstrap.class).isEmpty());
            assertInstanceOf(StereotypeBean.class, context.getBean("fixtureStereotype"));

            assertTrue(AopUtils.isJdkDynamicProxy(context.getBean("fixtureJdkProxy", ProxyContract.class)));
            assertTrue(AopUtils.isCglibProxy(context.getBean("fixtureCglibProxy", ProxyTarget.class)));
            assertTrue(AopUtils.isCglibProxy(context.getBean("fixtureRequestScoped")));
            assertTrue(context.getBeanFactory().containsBeanDefinition("fixtureRequestScoped"));
            assertTrue(context.getBeanFactory().containsBeanDefinition("fixtureSessionScoped"));
            assertTrue(context.getBeanFactory().containsBeanDefinition("fixtureApplicationScoped"));
            assertEquals("fixture", context.getBeanFactory().getBeanDefinition("fixtureCustomScoped").getScope());
            assertNotNull(context.getBeanFactory().getRegisteredScope("fixture"));
            assertTrue(context.getBeanFactory().isSingleton("fixtureLifecycle"));
            assertEquals("request", context.getBeanFactory().getBeanDefinition(
                    "scopedTarget.fixtureRequestScoped").getScope());
            assertEquals("session", context.getBeanFactory().getBeanDefinition(
                    "scopedTarget.fixtureSessionScoped").getScope());
            assertEquals("application", context.getBeanFactory().getBeanDefinition(
                    "scopedTarget.fixtureApplicationScoped").getScope());
            assertEquals("request", context.getBeanFactory().getBeanDefinition(
                    "scopedTarget.fixtureRequestAttribute").getScope());
            assertEquals("session", context.getBeanFactory().getBeanDefinition(
                    "scopedTarget.fixtureSessionAttribute").getScope());

            assertEquals(0, Counters.lazyBeans.get());
            assertEquals(0, Counters.prototypes.get());
            assertEquals(0, Counters.factoryBeans.get());
            assertEquals(0, Counters.factoryProducts.get());
            assertEquals(1, LifecycleBean.initialized.get());
            context.getBeanFactory().registerSingleton("fixtureManualSingleton", new ManualBean());
            assertTrue(context.containsBean("fixtureManualSingleton"));

            ServletRegistration servletOne = servletContext(context).getServletRegistrations().get("fixtureServletOne");
            ServletRegistration servletTwo = servletContext(context).getServletRegistrations().get("fixtureServletTwo");
            assertNotNull(servletOne);
            assertNotNull(servletTwo);
            assertEquals(EducationFixtureConfiguration.FixtureServlet.class.getName(), servletOne.getClassName());
            assertEquals(servletOne.getClassName(), servletTwo.getClassName());
            assertEquals(java.util.Set.of("/fixture/raw/*", "/fixture/raw-alt/*"),
                    servletOne.getMappings());
            assertTrue(servletContext(context).getServletRegistrations().containsKey("dispatcherServlet"));

            FilterRegistration urlFilter = servletContext(context).getFilterRegistrations().get("fixtureUrlFilter");
            FilterRegistration servletFilter = servletContext(context).getFilterRegistrations()
                    .get("fixtureServletNameFilter");
            assertEquals(java.util.Set.of("/fixture/*"), urlFilter.getUrlPatternMappings());
            assertEquals(java.util.Set.of("dispatcherServlet"), servletFilter.getServletNameMappings());
            assertEquals(3, context.getBeansOfType(org.springframework.boot.web.servlet.ServletListenerRegistrationBean.class)
                    .size());
            assertEquals(1, Counters.contextInitialized.get());
            assertEquals(0, context.getBeansOfType(EducationFixtureConfiguration.UnregisteredFixtureListener.class)
                    .size());

            ViewFixtureController views = context.getBean(ViewFixtureController.class);
            ExtendedModelMap model = new ExtendedModelMap();
            assertEquals("fixture", views.literalView(model));
            assertEquals("safe", model.get("fixtureLiteral"));
            ModelAndView modelAndView = views.modelAndView();
            assertEquals("fixture-detail", modelAndView.getViewName());
            assertEquals("safe", modelAndView.getModel().get("detailMarker"));
            assertEquals("chosen-view", views.dynamicView("chosen-view", new ExtendedModelMap()));
            assertEquals("safe", views.literalAttributeAndView("dynamicAttribute", "safe")
                    .getModel().get("dynamicAttribute"));

            int port = ((ServletWebServerApplicationContext) context).getWebServer().getPort();
            Counters.filterOrder.clear();
            HttpResult methodGet = request(port, "/fixture-app/fixture/method", "GET", Map.of());
            assertEquals(200, methodGet.status());
            assertEquals("GET", methodGet.body());
            assertEquals(List.of("url-filter", "servlet-name-filter"), List.copyOf(Counters.filterOrder));
            assertEquals("POST", request(port, "/fixture-app/fixture/method", "POST", Map.of()).body());
            assertEquals("multi", request(port, "/fixture-app/fixture/multi-alias", "GET", Map.of()).body());
            assertEquals("condition-one", request(port, "/fixture-app/fixture/condition?mode=one", "GET",
                    Map.of("X-Fixture", "on", "Accept", "text/plain")).body());
            assertEquals("condition-two", request(port, "/fixture-app/fixture/condition?mode=two", "GET",
                    Map.of("X-Fixture", "on", "Accept", "text/plain")).body());
            HttpResult postCondition = request(port, "/fixture-app/fixture/condition?mode=post", "POST",
                    Map.of("X-Fixture", "on", "Content-Type", "text/plain", "Accept", "application/json"));
            assertEquals(200, postCondition.status());
            assertTrue(postCondition.contentType().contains("application/json"));
            assertTrue(postCondition.body().contains("\"condition\":\"post\""));
            assertEquals("overload-base", request(port, "/fixture-app/fixture/overload", "GET", Map.of()).body());
            assertEquals("overload-yes", request(port, "/fixture-app/fixture/overload?detail=yes", "GET", Map.of()).body());
            assertEquals("service:mapper:repository",
                    request(port, "/fixture-app/fixture/direct", "GET", Map.of()).body());
            assertEquals("plain", request(port, "/fixture-app/fixture/plain", "GET", Map.of()).body());
            HttpResult rest = request(port, "/fixture-app/fixture/rest", "GET", Map.of());
            assertEquals(200, rest.status());
            assertTrue(rest.contentType().contains("application/json"));
            assertTrue(rest.body().contains("\"result\":\"ready\""));
            HttpResult redirect = request(port, "/fixture-app/fixture/redirect", "GET", Map.of());
            assertEquals(302, redirect.status());
            assertEquals("/fixture-app/fixture/method", redirect.header("Location"));
            HttpResult servletRedirect = request(port, "/fixture-app/fixture/dispatch/redirect", "GET", Map.of());
            assertEquals(302, servletRedirect.status());
            assertEquals("http://127.0.0.1:" + port + "/fixture/dispatch/target", servletRedirect.header("Location"));
            HttpResult contextRedirect = request(port, "/fixture-app/fixture/dispatch/context-redirect", "GET", Map.of());
            assertEquals(302, contextRedirect.status());
            assertEquals("http://127.0.0.1:" + port + "/fixture-app/fixture/dispatch/target",
                    contextRedirect.header("Location"));
            HttpResult springRedirect = request(port, "/fixture-app/fixture/redirect-view", "GET", Map.of());
            assertEquals(302, springRedirect.status());
            assertEquals("http://127.0.0.1:" + port + "/fixture-app/fixture/view", springRedirect.header("Location"));
            assertEquals(500, request(port, "/fixture-app/fixture/failure", "GET", Map.of()).status());
            assertEquals(1, Counters.errorDispatches.get());
            assertEquals(404, request(port, "/fixture-app/unmapped-fixture-path", "GET", Map.of()).status());
            assertEquals(2, Counters.errorDispatches.get());
            assertEquals("request", request(port, "/fixture-app/fixture/scope/request", "GET", Map.of()).body());
            assertEquals("sharedAttribute:request:sharedAttribute:session",
                    request(port, "/fixture-app/fixture/scope/attributes", "GET", Map.of()).body());
            HttpResult parameters = request(port, "/fixture-app/fixture/parameters?value=safe", "GET", Map.of());
            assertEquals("safe", parameters.body());
            assertEquals("/fixture-app/fixture/parameters", parameters.header("X-Fixture-Request"));

            assertEquals("fixture-servlet", request(port, "/fixture-app/fixture/raw/one", "GET", Map.of()).body());
            assertEquals("fixture-servlet", request(port, "/fixture-app/fixture/raw-alt/two", "GET", Map.of()).body());
            assertEquals("fixture-servlet", request(port, "/fixture-app/fixture/other/three", "GET", Map.of()).body());
            assertEquals(403, request(port, "/fixture-app/fixture/blocked/target", "GET", Map.of()).status());
            assertEquals(0, Counters.terminatingFilterHandlers.get());
            assertEquals(403, request(port, "/fixture-app/fixture/conditional/target", "GET", Map.of()).status());
            assertEquals(200, request(port, "/fixture-app/fixture/conditional/target", "GET",
                    Map.of("X-Fixture-Continue", "yes")).status());
            assertEquals(1, Counters.handlers.get());

            Counters.filterOrder.clear();
            assertEquals("forwarded", request(port, "/fixture-app/fixture/dispatch/forward", "GET", Map.of()).body());
            assertEquals(List.of("url-filter", "servlet-name-filter", "url-filter", "servlet-name-filter"),
                    List.copyOf(Counters.filterOrder));
            Counters.filterOrder.clear();
            assertEquals("any-forward", request(port, "/fixture-app/fixture/dispatch/any-forward", "GET", Map.of()).body());
            Counters.filterOrder.clear();
            assertEquals("included", request(port, "/fixture-app/fixture/dispatch/include", "GET", Map.of()).body());
            assertEquals(2, Counters.filterOrder.stream().filter("url-filter"::equals).count());
            assertEquals(1, Counters.filterOrder.stream().filter("servlet-name-filter"::equals).count());
            assertEquals("dynamic", request(port, "/fixture-app/fixture/dispatch/dynamic?path=/fixture/dispatch/target",
                    "GET", Map.of()).body());
            assertTrue(Counters.filterOrder.contains("url-filter"));
            assertEquals("session-invalidated", request(port, "/fixture-app/fixture/session/invalidate", "GET", Map.of()).body());
            assertTrue(Counters.requestInitialized.get() > 0);
            assertEquals(2, Counters.sessionsCreated.get());
            assertEquals(2, Counters.sessionsDestroyed.get());
            assertEquals(0, Counters.unregisteredListenerCallbacks.get());

            Object prototype = context.getBean("fixturePrototype");
            assertEquals(1, Counters.prototypes.get());
            context.getAutowireCapableBeanFactory().destroyBean(prototype);
            assertEquals(1, Counters.prototypeDestructions.get());
            assertEquals(0, Counters.lazyBeans.get());
            assertEquals(0, Counters.factoryBeans.get());
            assertEquals(0, Counters.factoryProducts.get());
        }
        assertEquals(1, LifecycleBean.destroyed.get());
    }

    @Test
    void servletStructureFactsPreserveContainerAndStaticWebBoundaries() {
        Counters.reset();
        try (ConfigurableApplicationContext context = start()) {
            CollectionContext collectionContext = new CollectionContext(context, "servlet-structure-host", "instance");
            List<com.mapinboot.core.collection.CollectorAdapter> collectors = List.of(
                    new BeanRegistrationCollectorAdapter(), new ServletRegistrationCollectorAdapter(),
                    new ServletFilterCollectorAdapter(), new ServletListenerCollectorAdapter());
            CollectionReport report = new CollectionProvider().execute(collectionContext, collectors);
            List<Fact> frameworkFacts = report.facts().stream()
                    .filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type())).toList();

            Fact servletContextFact = frameworkFact(frameworkFacts,
                    MapInBootConstants.FrameworkObjectKind.SERVLET_CONTEXT, null);
            assertEquals("/fixture-app", servletContextFact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.CONTEXT_PATH));

            Fact firstServlet = frameworkFact(frameworkFacts,
                    MapInBootConstants.FrameworkObjectKind.SERVLET_REGISTRATION, "fixtureServletOne");
            Fact secondServlet = frameworkFact(frameworkFacts,
                    MapInBootConstants.FrameworkObjectKind.SERVLET_REGISTRATION, "fixtureServletTwo");
            Fact dispatcher = frameworkFact(frameworkFacts,
                    MapInBootConstants.FrameworkObjectKind.SERVLET_REGISTRATION, "dispatcherServlet");
            assertEquals(EducationFixtureConfiguration.FixtureServlet.class.getName(), firstServlet.attributes()
                    .get(MapInBootConstants.FactAttribute.SERVLET_CLASS));
            assertEquals(firstServlet.attributes().get(MapInBootConstants.FactAttribute.SERVLET_CLASS),
                    secondServlet.attributes().get(MapInBootConstants.FactAttribute.SERVLET_CLASS));
            assertFalse(firstServlet.subjectKey().equals(secondServlet.subjectKey()));
            assertEquals(Set.of("/fixture/raw/*", "/fixture/raw-alt/*"), new HashSet<>(mappings(firstServlet)));
            assertEquals("PATH", mappingKind(firstServlet, "/fixture/raw/*"));
            assertEquals("DISPATCHER", dispatcher.attributes().get("servletKind"));
            assertEquals("3", firstServlet.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LOAD_ON_STARTUP));
            assertEquals("TOMCAT_WRAPPER", firstServlet.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LOAD_ON_STARTUP_SOURCE));
            assertEquals("CONTAINER_STARTUP", firstServlet.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LOAD_ON_STARTUP_CONDITION));
            assertEquals("ON_DEMAND", dispatcher.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LOAD_ON_STARTUP_CONDITION));
            assertEquals("3", firstServlet.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_COUNT));
            assertEquals("NOT_OBSERVED", firstServlet.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_PREFIX
                            + "0.executionStatus"));
            assertEquals("CONTAINER_DISPATCH_CONDITION", firstServlet.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_PREFIX
                            + "1.managementCondition"));
            assertEquals("UNKNOWN", dispatcher.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.ASYNC_SUPPORTED));
            assertEquals(2, report.facts().stream().filter(fact ->
                    MapInBootConstants.FactType.SERVLET_REGISTRATION.equals(fact.type())
                            && "fixtureServletOne".equals(fact.attributes()
                                    .get(MapInBootConstants.FactAttribute.SERVLET_NAME))).count());

            Fact urlFilter = frameworkFact(frameworkFacts,
                    MapInBootConstants.FrameworkObjectKind.FILTER_REGISTRATION, "fixtureUrlFilter");
            Fact servletNameFilter = frameworkFact(frameworkFacts,
                    MapInBootConstants.FrameworkObjectKind.FILTER_REGISTRATION, "fixtureServletNameFilter");
            assertEquals("3", urlFilter.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_COUNT));
            assertEquals("DO_FILTER", urlFilter.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_PREFIX + "1.kind"));
            assertEquals("NOT_OBSERVED", urlFilter.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_PREFIX
                            + "1.executionStatus"));
            assertEquals(List.of("URL_PATTERN"), mappingKinds(urlFilter));
            assertEquals(List.of("/fixture/*"), mappingsList(urlFilter));
            assertEquals(List.of("SERVLET_NAME"), mappingKinds(servletNameFilter));
            assertEquals(List.of("dispatcherServlet"), mappingsList(servletNameFilter));
            Set<String> dispatchers = new HashSet<>(List.of(urlFilter.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.DISPATCHER_TYPES).split(",")));
            assertEquals(Set.of("REQUEST", "FORWARD", "INCLUDE", "ERROR"), dispatchers);
            int urlOrder = Integer.parseInt(urlFilter.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER));
            int servletFilterOrder = Integer.parseInt(servletNameFilter.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER));
            assertTrue(urlOrder < servletFilterOrder);
            assertEquals("TOMCAT_FILTER_MAP", urlFilter.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER_SOURCE));
            assertEquals("FILTER_MAPPING_REGISTRATION", urlFilter.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER_KIND));

            List<Fact> listenerRegistrations = frameworkFacts.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.LISTENER_REGISTRATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
            assertTrue(listenerRegistrations.stream().anyMatch(fact -> fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE)
                    .equals(EducationFixtureConfiguration.FixtureContextListener.class.getName())
                    && fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.EVENT_DOMAIN_PREFIX + "0")
                            .equals("SERVLET_CONTEXT")),
                    () -> "listener status=" + report.statusByAdapter() + " diagnostics=" + report.diagnostics()
                            + " facts=" + listenerRegistrations);
            assertTrue(listenerRegistrations.stream().anyMatch(fact -> fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE)
                    .equals(EducationFixtureConfiguration.FixtureRequestListener.class.getName())
                    && fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.EVENT_DOMAIN_PREFIX + "0")
                            .equals("REQUEST")));
            assertTrue(listenerRegistrations.stream().anyMatch(fact -> fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE)
                    .equals(EducationFixtureConfiguration.FixtureSessionListener.class.getName())
                    && fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.EVENT_DOMAIN_PREFIX + "0")
                            .equals("SESSION")));
            assertTrue(listenerRegistrations.stream().allMatch(fact -> "NOT_OBSERVED".equals(
                    fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_PREFIX
                            + "0.executionStatus"))));
            assertTrue(frameworkFacts.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                            && "SERVLET_LISTENER_DECLARATION".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.SITE_KIND)))
                    .allMatch(fact -> "NOT_OBSERVED".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.EXECUTION_STATUS))));
            assertFalse(listenerRegistrations.stream().anyMatch(fact -> fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE)
                    .equals(EducationFixtureConfiguration.UnregisteredFixtureListener.class.getName())));

            List<Fact> usageFacts = frameworkFacts.stream().filter(fact ->
                    Set.of(MapInBootConstants.FrameworkObjectKind.WEB_API_USAGE,
                            MapInBootConstants.FrameworkObjectKind.REQUEST_TYPE,
                            MapInBootConstants.FrameworkObjectKind.RESPONSE_TYPE,
                            MapInBootConstants.FrameworkObjectKind.SESSION_TYPE).contains(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
            assertTrue(usageFacts.stream().anyMatch(fact -> MapInBootConstants.FrameworkObjectKind.REQUEST_TYPE.equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.OBJECT_KIND))));
            assertTrue(usageFacts.stream().anyMatch(fact -> MapInBootConstants.FrameworkObjectKind.RESPONSE_TYPE.equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.OBJECT_KIND))));
            assertTrue(usageFacts.stream().anyMatch(fact -> MapInBootConstants.FrameworkObjectKind.SESSION_TYPE.equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.OBJECT_KIND))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "DECLARE_SERVLET_CONTEXT_PARAMETER".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))));
            assertUsage(usageFacts, "ATTRIBUTE_READ", "REQUEST", "fixture.shared", "LITERAL");
            assertUsage(usageFacts, "ATTRIBUTE_WRITE", "REQUEST", "fixture.shared", "LITERAL");
            assertUsage(usageFacts, "ATTRIBUTE_REMOVE", "REQUEST", "fixture.shared", "LITERAL");
            assertUsage(usageFacts, "ATTRIBUTE_READ", "SESSION", "fixture.shared", "LITERAL");
            assertUsage(usageFacts, "ATTRIBUTE_READ", "APPLICATION", "fixture.shared", "LITERAL");
            assertTrue(usageFacts.stream().anyMatch(fact -> "ATTRIBUTE_READ".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.OPERATION))
                    && "DYNAMIC_OR_UNRESOLVED".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS))
                    && !fact.attributes().containsKey(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME)));
            assertTrue(usageFacts.stream().anyMatch(fact -> "SESSION_ACQUIRE_CREATE_CAPABLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "SESSION_ACQUIRE_NO_CREATE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "SESSION_INVALIDATE_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "FORWARD_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))
                    && "/fixture/dispatch/target".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "INCLUDE_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))
                    && "/fixture/dispatch/include".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "FORWARD_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))
                    && "DYNAMIC_OR_UNRESOLVED".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS))));
            assertEquals(1, usageFacts.stream().filter(fact -> "FORWARD_POSSIBLE".equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OPERATION))
                    && "DYNAMIC_OR_UNRESOLVED".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS))
                    && fact.attributes().get(MapInBootConstants.FactAttribute.CODE_LOCATION)
                            .contains("$WebApiUsageFixture#dispatch"))
                    .count());
            assertTrue(usageFacts.stream().anyMatch(fact -> "FORWARD_POSSIBLE".equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OPERATION))
                    && "UNRESOLVED_RECEIVER".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS))
                    && fact.attributes().get(MapInBootConstants.FactAttribute.CODE_LOCATION)
                            .contains("$WebApiUsageFixture#dispatch")));
            assertFalse(usageFacts.stream().anyMatch(fact -> "FORWARD_POSSIBLE".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.OPERATION))
                    && "/fixture/branch/literal".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "REDIRECT_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))
                    && "/fixture/method".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "ERROR_DISPATCH_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "FILTER_CHAIN_CONTINUE_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))
                    && fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DECLARING_CLASS)
                            .equals(EducationFixtureConfiguration.TraceFilter.class.getName())
                    && "POSSIBLE".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.CONTINUATION))));
            assertTrue(usageFacts.stream().anyMatch(fact -> "FILTER_CHAIN_CONTINUE_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))
                    && fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DECLARING_CLASS)
                            .equals(EducationFixtureConfiguration.ConditionalFilter.class.getName())));
            assertFalse(usageFacts.stream().anyMatch(fact -> fact.attributes().get(
                    MapInBootConstants.FactAttribute.API_OWNER) != null
                    && EducationFixtureConfiguration.UnrelatedAttributeOwner.class.getName().equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.API_OWNER))));
            assertFalse(usageFacts.stream().anyMatch(fact -> fact.attributes().values().stream()
                    .anyMatch(value -> value.contains("TERMINATE"))));
            assertFalse(usageFacts.stream().anyMatch(fact -> fact.attributes().values().stream()
                    .anyMatch(value -> value.contains("never-export-me"))));

            AnalysisReport analysis = new AnalysisProvider().execute(
                    new AnalysisContext(report, "servlet-structure-host"),
                    List.of(new ServletStructureAnalysisAdapter()));
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    MapInBootConstants.FrameworkRelationKind.FILTERS.equals(relation.attributes()
                            .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && "dispatcherServlet".equals(relation.attributes().get("mapping"))
                            && relation.attributes().containsKey(
                                    MapInBootConstants.FrameworkObjectAttribute.FILTER_ORDER)));
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    MapInBootConstants.FrameworkRelationKind.USES_ATTRIBUTE.equals(relation.attributes()
                            .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && "SESSION".equals(relation.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_SCOPE))
                    && relation.confidence() == com.mapinboot.core.common.status.Confidence.LIKELY));

            Set<String> firstFactIds = new TreeSet<>(report.facts().stream().map(Fact::id).toList());
            CollectionReport repeated = new CollectionProvider().execute(collectionContext,
                    List.of(new BeanRegistrationCollectorAdapter(), new ServletRegistrationCollectorAdapter(),
                            new ServletFilterCollectorAdapter(), new ServletListenerCollectorAdapter()));
            assertEquals(firstFactIds, new TreeSet<>(repeated.facts().stream().map(Fact::id).toList()));
            assertEquals(0, Counters.sessionsCreated.get());
            assertEquals(0, Counters.sessionsDestroyed.get());
            assertEquals(0, Counters.requestInitialized.get());
            assertEquals(0, Counters.unregisteredListenerCallbacks.get());
        }
    }

    @Test
    void mvcBoundaryFactsPreserveDeclarationsOwnershipAndDispatchLimits() {
        Counters.reset();
        try (ConfigurableApplicationContext context = start()) {
            String serviceId = "mvc-boundary-host";
            CollectionContext collectionContext = new CollectionContext(context, serviceId, "instance");
            List<com.mapinboot.core.collection.CollectorAdapter> collectors = List.of(
                    new BeanRegistrationCollectorAdapter(), new EndpointMappingCollectorAdapter(),
                    new ServletRegistrationCollectorAdapter(), new ServletFilterCollectorAdapter(),
                    new ServletListenerCollectorAdapter());
            CollectionReport collected = new CollectionProvider().execute(collectionContext, collectors);
            AnalysisReport analysis = new AnalysisProvider().execute(new AnalysisContext(collected, serviceId),
                    List.of(new MvcBoundaryAnalysisAdapter(), new ServletStructureAnalysisAdapter(),
                            new ScopeLifecycleAnalysisAdapter()));
            var runtimeMvc = new MvcRuntimeArchitectureCollector(context).collect(serviceId, collected);
            List<Fact> endpoints = collected.facts().stream()
                    .filter(fact -> MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())).toList();
            List<Fact> framework = collected.facts().stream()
                    .filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type())).toList();
            List<Fact> requestTypes = framework.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.REQUEST_TYPE.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
            List<Fact> responses = framework.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.RESPONSE_TYPE.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
            List<Fact> modelAttributes = framework.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.MODEL_ATTRIBUTE.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
            List<Fact> logicalViews = framework.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.LOGICAL_VIEW.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
            List<Fact> jspPages = framework.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.JSP_PAGE.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();

            assertTrue(endpoints.stream().anyMatch(fact -> "/fixture/method".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.PATH))
                    && "GET".equals(fact.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD))));
            assertTrue(endpoints.stream().anyMatch(fact -> "/fixture/method".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.PATH))
                    && "POST".equals(fact.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD))));
            String multiHandler = endpoints.stream().filter(fact -> "/fixture/multi".equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.PATH)))
                    .map(fact -> fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                    .findFirst().orElseThrow();
            assertTrue(endpoints.stream().anyMatch(fact -> "/fixture/multi-alias".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.PATH))
                    && multiHandler.equals(fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER))));
            assertEquals(2, endpoints.stream().filter(fact -> "/fixture/overload".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.PATH))).map(fact -> fact.attributes()
                    .get(MapInBootConstants.FactAttribute.HANDLER)).distinct().count());
            assertTrue(endpoints.stream().filter(fact -> "/fixture/condition".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.PATH))).anyMatch(fact ->
                    "mode=one".equals(fact.attributes().get("params"))
                            && "X-Fixture=on".equals(fact.attributes().get("headers"))));
            assertTrue(endpoints.stream().anyMatch(fact -> "/fixture/error".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.PATH))));
            assertFalse(endpoints.stream().anyMatch(fact -> "/unmapped-fixture-path".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.PATH))));

            Fact directEndpoint = endpoints.stream().filter(fact -> "/fixture/direct".equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            String directHandler = directEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
            Fact controllerBean = framework.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                            && "frameworkFixtureController".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                    .findFirst().orElseThrow();
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    directHandler.equals(relation.sourceKey())
                            && controllerBean.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.HANDLES.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            assertEquals(1, analysis.relations().stream().filter(relation ->
                    directHandler.equals(relation.sourceKey())
                            && controllerBean.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.HANDLES.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))).count());

            Fact pathVariable = requestTypes.stream().filter(fact -> "PATH_VARIABLE".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.BOUNDARY_KIND)))
                    .filter(fact -> "id".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME)))
                    .findFirst().orElseThrow();
            Fact requestParam = requestTypes.stream().filter(fact -> "REQUEST_PARAM".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.BOUNDARY_KIND)))
                    .filter(fact -> "mode".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME)))
                    .findFirst().orElseThrow();
            Fact requestBody = requestTypes.stream().filter(fact -> "REQUEST_BODY".equals(fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.BOUNDARY_KIND))).findFirst().orElseThrow();
            Fact modelInput = requestTypes.stream().filter(fact -> "MODEL_ATTRIBUTE".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.BOUNDARY_KIND)))
                    .filter(fact -> "form".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME)))
                    .findFirst().orElseThrow();
            assertEquals(String.class.getName(), requestParam.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE));
            assertEquals("DECLARED", requestParam.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.NAME_STATUS));
            assertEquals(EducationFixtureConfiguration.FixtureForm.class.getName(), modelInput.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE));
            assertEquals(EducationFixtureConfiguration.FixtureForm.class.getName(), requestBody.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE));
            assertFalse(requestBody.attributes().containsKey("value"));
            assertTrue(framework.stream().noneMatch(fact ->
                    MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                            && EducationFixtureConfiguration.FixtureForm.class.getName().equals(fact.attributes()
                                    .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE))));
            assertFalse(collected.facts().stream().anyMatch(fact -> fact.attributes().values().stream()
                    .anyMatch(value -> value.contains("never-export-me")
                            || value.contains("do-not-export-model-value-c5")
                            || value.contains("do-not-export-jsp-body-c5")
                            || value.contains("do-not-export-jsp-body-c6")
                            || value.contains("jspCommentFake") || value.contains("htmlCommentFake")
                            || value.contains("scriptletFake"))));
            assertFalse(collected.evidence().stream().anyMatch(item -> item.location().contains("never-export-me")
                    || item.summary().contains("never-export-me")
                    || item.location().contains("do-not-export-model-value-c5")
                    || item.summary().contains("do-not-export-model-value-c5")
                    || item.location().contains("do-not-export-jsp-body-c5")
                    || item.summary().contains("do-not-export-jsp-body-c5")
                    || item.location().contains("do-not-export-jsp-body-c6")
                    || item.summary().contains("do-not-export-jsp-body-c6")));
            assertNotNull(pathVariable);

            Fact restResponse = responses.stream().filter(fact -> fact.attributes().get(
                            MapInBootConstants.FactAttribute.HANDLER) != null
                            && fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                                    .contains("PlainFixtureController#plain"))
                    .findFirst().orElseThrow();
            assertEquals("RESPONSE_BODY", restResponse.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.RESPONSE_KIND));
            assertFalse(logicalViews.stream().anyMatch(fact -> fact.attributes().get(
                            MapInBootConstants.FactAttribute.HANDLER)
                            .equals(restResponse.attributes().get(MapInBootConstants.FactAttribute.HANDLER))));
            assertFalse(jspPages.stream().anyMatch(fact -> fact.attributes().get(
                            MapInBootConstants.FactAttribute.HANDLER)
                            .equals(restResponse.attributes().get(MapInBootConstants.FactAttribute.HANDLER))));
            Fact plainEndpoint = endpoints.stream().filter(fact -> "/fixture/plain".equals(fact.attributes().get(
                    MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertFalse(plainEndpoint.attributes().containsKey("produces"));
            Fact entityResponse = responses.stream().filter(fact -> fact.attributes().get(
                            MapInBootConstants.FactAttribute.HANDLER) != null
                            && fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                                    .contains("FrameworkFixtureController#rest"))
                    .findFirst().orElseThrow();
            assertEquals("HTTP_ENTITY", entityResponse.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.RESPONSE_KIND));
            assertTrue(entityResponse.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.GENERIC_RETURN_TYPE).contains("java.util.Map"));
            assertTrue(responses.stream().anyMatch(fact -> fact.attributes().get(
                            MapInBootConstants.FactAttribute.HANDLER) != null
                            && fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                                    .contains("FrameworkFixtureController#httpEntity")
                            && "HTTP_ENTITY".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.RESPONSE_KIND))
                            && fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.GENERIC_RETURN_TYPE)
                                    .contains("java.lang.String")));
            assertFalse(responses.stream().anyMatch(fact -> fact.attributes().containsKey("selectedConverter")));
            Set<String> runtimeKinds = runtimeMvc.components().stream()
                    .map(com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.RuntimeComponent::kind)
                    .collect(java.util.stream.Collectors.toSet());
            assertTrue(runtimeKinds.containsAll(Set.of("HANDLER_MAPPING", "HANDLER_ADAPTER", "ARGUMENT_RESOLVER",
                    "MESSAGE_CONVERTER")));
            assertTrue(responses.stream().anyMatch(fact -> fact.attributes().get(
                            MapInBootConstants.FactAttribute.HANDLER) != null
                            && fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                                    .contains("ViewFixtureController#modelMap")
                            && "MODEL_MAP_UNRESOLVED".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.RESPONSE_KIND))));
            assertTrue(responses.stream().anyMatch(fact -> fact.attributes().get(
                            MapInBootConstants.FactAttribute.HANDLER) != null
                            && fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                                    .contains("ViewFixtureController#modelReturn")
                            && "MODEL_DECLARATION".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.RESPONSE_KIND))));
            assertTrue(responses.stream().anyMatch(fact -> fact.attributes().get(
                            MapInBootConstants.FactAttribute.HANDLER) != null
                            && fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                                    .contains("ViewFixtureController#viewObject")
                            && "VIEW_DECLARATION".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.RESPONSE_KIND))));

            assertTrue(logicalViews.stream().anyMatch(fact -> "fixture".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME))));
            assertTrue(logicalViews.stream().anyMatch(fact -> "fixture-detail".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME))));
            Fact redirectViewEndpoint = endpoints.stream().filter(fact -> "/fixture/redirect-view".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Fact forwardViewEndpoint = endpoints.stream().filter(fact -> "/fixture/forward-view".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Fact ordinaryViewEndpoint = endpoints.stream().filter(fact -> "/fixture/view".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    redirectViewEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && ordinaryViewEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.REDIRECTS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && "NEW_REQUEST".equals(relation.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY))));
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    forwardViewEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && ordinaryViewEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.FORWARDS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && "SAME_REQUEST".equals(relation.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY))));
            String dynamicViewHandler = endpoints.stream().filter(fact -> "/fixture/dynamic-view".equals(
                            fact.attributes().get(MapInBootConstants.FactAttribute.PATH)))
                    .map(fact -> fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)).findFirst().orElseThrow();
            assertFalse(logicalViews.stream().anyMatch(fact -> dynamicViewHandler.equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.HANDLER))));
            assertFalse(jspPages.stream().anyMatch(fact -> dynamicViewHandler.equals(fact.attributes()
                    .get(MapInBootConstants.FactAttribute.HANDLER))));
            assertTrue(responses.stream().anyMatch(fact -> "1".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.DYNAMIC_MODEL_ATTRIBUTE_COUNT))
                    && fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(dynamicViewHandler)));
            assertTrue(modelAttributes.stream().anyMatch(fact -> "fixtureLiteral".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME))));
            assertTrue(modelAttributes.stream().anyMatch(fact -> "mapLiteral".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME))));
            assertTrue(modelAttributes.stream().anyMatch(fact -> "detailMarker".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME))
                    && String.class.getName().equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE))));
            assertFalse(modelAttributes.stream().anyMatch(fact -> "notModel".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME))));
            assertFalse(modelAttributes.stream().anyMatch(fact -> "name".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME))));
            assertFalse(requestTypes.stream().anyMatch(fact -> "IMPLICIT_MODEL_ATTRIBUTE".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.BOUNDARY_KIND))
                    && fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE)
                            .startsWith("jakarta.servlet.")));
            assertTrue(jspPages.stream().anyMatch(fact -> "/WEB-INF/jsp/fixture.jsp".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.RESOURCE_PATH))
                    && "/WEB-INF/jsp/".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.VIEW_PREFIX))
                    && ".jsp".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.VIEW_SUFFIX))
                    && "EXISTS_UNCOMPILED".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.RESOURCE_STATUS))));
            assertEquals(AnalysisStatus.READY, analysis.statusByAdapter().get(
                    MapInBootConstants.AdapterId.STARTER_SCOPE_LIFECYCLE),
                    () -> analysis.diagnostics().toString());
            List<Fact> jspScopeDeclarations = framework.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.SCOPE_DECLARATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))).toList();
            assertTrue(jspScopeDeclarations.stream().anyMatch(fact ->
                    "pageBean".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME))
                            && "page".equals(fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE))
                            && "DEFAULT_SCOPE".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.SCOPE_SOURCE))));
            Set<String> jspScopes = jspScopeDeclarations.stream()
                    .map(fact -> fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE))
                    .collect(java.util.stream.Collectors.toSet());
            assertTrue(jspScopes.containsAll(Set.of("page", "request", "session", "application")));
            Fact pageBean = jspScopeDeclarations.stream().filter(fact -> "pageBean".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME)))
                    .findFirst().orElseThrow();
            assertEquals("java.util.Date", pageBean.attributes().get("className"));
            assertEquals("LOOKUP_OR_CREATE_IF_ABSENT", pageBean.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.CREATION_CONDITION));
            Fact lookupOnly = jspScopeDeclarations.stream().filter(fact -> "lookupOnly".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME))).findFirst().orElseThrow();
            assertEquals("LOOKUP_ONLY", lookupOnly.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.CREATION_CONDITION));
            assertEquals("java.lang.CharSequence", lookupOnly.attributes().get("typeName"));
            assertFalse(lookupOnly.attributes().containsKey("className"));
            Fact dynamicClass = jspScopeDeclarations.stream().filter(fact -> "dynamicClassBean".equals(
                            fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME)))
                    .findFirst().orElseThrow();
            assertEquals("UNKNOWN", dynamicClass.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.CREATION_CONDITION));
            assertFalse(dynamicClass.attributes().containsKey("className"));
            assertEquals("NOT_OBSERVED", lookupOnly.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.EXECUTION_STATUS));
            assertFalse(jspScopeDeclarations.stream().anyMatch(fact -> Set.of("jspCommentFake", "htmlCommentFake",
                            "scriptletFake").contains(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME))));
            assertFalse(jspScopeDeclarations.stream().anyMatch(fact -> Set.of("fixtureLiteral", "mapLiteral")
                    .contains(fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME))));
            assertTrue(jspScopeDeclarations.stream().allMatch(fact -> "JSP".equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.SCOPE_DOMAIN))));
            Fact sourceJsp = jspPages.stream().filter(fact -> "/WEB-INF/jsp/fixture.jsp".equals(fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.RESOURCE_PATH))).findFirst().orElseThrow();
            Fact targetJsp = jspPages.stream().filter(fact -> "/WEB-INF/jsp/fixture-detail.jsp".equals(fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.RESOURCE_PATH))).findFirst().orElseThrow();
            assertTrue(analysis.relations().stream().anyMatch(relation -> sourceJsp.subjectKey().equals(
                            relation.sourceKey()) && jspScopeDeclarations.stream().anyMatch(declaration ->
                                    declaration.subjectKey().equals(relation.targetKey()))
                            && MapInBootConstants.FrameworkRelationKind.OWNS.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            assertTrue(analysis.relations().stream().anyMatch(relation -> sourceJsp.subjectKey().equals(
                            relation.sourceKey()) && targetJsp.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.INCLUDES.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && relation.attributes().get("referenceKinds").contains("JSP_INCLUDE")));
            assertTrue(analysis.relations().stream().anyMatch(relation -> sourceJsp.subjectKey().equals(
                            relation.sourceKey()) && targetJsp.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.INCLUDES.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && relation.attributes().get("referenceKinds").contains("STATIC_INCLUDE")));
            assertTrue(analysis.relations().stream().anyMatch(relation -> sourceJsp.subjectKey().equals(
                            relation.sourceKey()) && targetJsp.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.FORWARDS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            assertFalse(analysis.relations().stream().anyMatch(relation -> sourceJsp.subjectKey().equals(
                            relation.sourceKey()) && "UNKNOWN".equals(relation.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.TARGET_PATH))));
            assertTrue(framework.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                            && "SERVLET_LISTENER_DECLARATION".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.SITE_KIND)))
                    .allMatch(declaration -> analysis.relations().stream().filter(relation ->
                            declaration.subjectKey().equals(relation.targetKey())
                                    && MapInBootConstants.FrameworkRelationKind.DECLARES_LIFECYCLE.equals(
                                            relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND)))
                            .count() == 1));
            Fact lifecycleOwner = framework.stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                            && "fixtureLifecycle".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                    .findFirst().orElseThrow();
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    lifecycleOwner.subjectKey().equals(relation.sourceKey())
                            && MapInBootConstants.FrameworkRelationKind.DECLARES_LIFECYCLE.equals(
                                    relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && relation.confidence() == com.mapinboot.core.common.status.Confidence.CONFIRMED));
            assertTrue(sourceJsp.attributes().entrySet().stream().anyMatch(entry ->
                    entry.getKey().startsWith(MapInBootConstants.FrameworkObjectAttribute.JSP_INCLUDE_PREFIX)
                            && "DYNAMIC_OR_UNRESOLVED".equals(entry.getValue())));
            Fact conditionalViewEndpoint = endpoints.stream().filter(fact -> "/fixture/conditional-view".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Set<String> conditionalViews = logicalViews.stream().filter(fact -> conditionalViewEndpoint.attributes()
                            .get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)))
                    .map(fact -> fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME))
                    .collect(java.util.stream.Collectors.toSet());
            assertEquals(Set.of("fixture", "fixture-detail"), conditionalViews);
            List<com.mapinboot.core.evidence.Relation> conditionalViewRelations = analysis.relations().stream()
                    .filter(relation -> conditionalViewEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey())
                            && MapInBootConstants.FrameworkRelationKind.RENDERS_VIEW.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND)))
                    .toList();
            assertEquals(2, conditionalViewRelations.size());
            assertTrue(conditionalViewRelations.stream().allMatch(relation ->
                    relation.confidence() == com.mapinboot.core.common.status.Confidence.LIKELY));
            assertTrue(logicalViews.stream().filter(fact -> conditionalViewEndpoint.attributes()
                            .get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)))
                    .anyMatch(fact -> fact.attributes().containsKey(
                            MapInBootConstants.FrameworkObjectAttribute.VIEW_RESOLVER_COUNT)
                            && fact.attributes().entrySet().stream().anyMatch(entry ->
                                    entry.getKey().contains(".prefix") && "/WEB-INF/jsp/".equals(entry.getValue()))
                            && fact.attributes().entrySet().stream().anyMatch(entry ->
                                    entry.getKey().contains(".suffix") && ".jsp".equals(entry.getValue()))));
            assertFalse(framework.stream().anyMatch(fact -> {
                String servletClass = fact.attributes().get(MapInBootConstants.FactAttribute.SERVLET_CLASS);
                return servletClass != null && servletClass.contains("JspServlet");
            }));

            Fact forwardEndpoint = endpoints.stream().filter(fact -> "/fixture/dispatch/forward".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Fact includeEndpoint = endpoints.stream().filter(fact -> "/fixture/dispatch/include".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Fact targetEndpoint = endpoints.stream().filter(fact -> "/fixture/dispatch/target".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Fact anyForwardEndpoint = endpoints.stream().filter(fact -> "/fixture/dispatch/any-forward".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertEquals("ANY", anyForwardEndpoint.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD));
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    anyForwardEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && targetEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.FORWARDS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && relation.confidence() == com.mapinboot.core.common.status.Confidence.LIKELY));
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    forwardEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && targetEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.FORWARDS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && "SAME_REQUEST".equals(relation.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY))));
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    includeEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && targetEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.INCLUDES.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && "SAME_REQUEST".equals(relation.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY))
                            && "INCLUDE".equals(relation.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.DISPATCHER_TYPE))));
            Fact conditionalForward = endpoints.stream().filter(fact -> "/fixture/dispatch/conditional-forward".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Fact conditionalTarget = endpoints.stream().filter(fact -> "/fixture/dispatch/conditional-target".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    conditionalForward.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && conditionalTarget.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.FORWARDS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && "CONDITION_DEPENDENT_POSSIBILITY".equals(relation.attributes().get("selectionStatus"))
                            && "FORWARD".equals(relation.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.DISPATCHER_TYPE))));
            Fact servletRedirectEndpoint = endpoints.stream().filter(fact -> "/fixture/dispatch/redirect".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Fact contextRedirectEndpoint = endpoints.stream().filter(fact -> "/fixture/dispatch/context-redirect".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertFalse(analysis.relations().stream().anyMatch(relation ->
                    servletRedirectEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && targetEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.REDIRECTS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    contextRedirectEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && targetEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.REDIRECTS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))
                            && "NEW_REQUEST".equals(relation.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY))
                            && "UNKNOWN".equals(relation.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.METHOD_TRANSITION))));
            Fact dynamicDispatchEndpoint = endpoints.stream().filter(fact -> "/fixture/dispatch/dynamic".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertFalse(analysis.relations().stream().anyMatch(relation ->
                    dynamicDispatchEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && targetEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.FORWARDS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            Fact externalRedirect = endpoints.stream().filter(fact -> "/fixture/dispatch/external-redirect".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertFalse(analysis.relations().stream().anyMatch(relation ->
                    externalRedirect.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && endpoints.stream().anyMatch(target ->
                            target.subjectKey().equals(relation.targetKey()))
                            && MapInBootConstants.FrameworkRelationKind.REDIRECTS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            Fact relativeRedirect = endpoints.stream().filter(fact -> "/fixture/relative-redirect-view".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertFalse(analysis.relations().stream().anyMatch(relation ->
                    relativeRedirect.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && endpoints.stream().anyMatch(target ->
                            target.subjectKey().equals(relation.targetKey()))
                            && MapInBootConstants.FrameworkRelationKind.REDIRECTS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            Fact redirectEndpoint = endpoints.stream().filter(fact -> "/fixture/redirect".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Fact redirectResponse = responses.stream().filter(fact -> redirectEndpoint.attributes().get(
                    MapInBootConstants.FactAttribute.HANDLER).equals(fact.attributes().get(
                            MapInBootConstants.FactAttribute.HANDLER))).findFirst().orElseThrow();
            assertEquals("NEW_REQUEST", redirectResponse.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.REQUEST_BOUNDARY));
            assertEquals("UNKNOWN", redirectResponse.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.METHOD_TRANSITION));
            Fact methodEndpoint = endpoints.stream().filter(fact -> "/fixture/method".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))
                    && "GET".equals(fact.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD)))
                    .findFirst().orElseThrow();
            assertFalse(analysis.relations().stream().anyMatch(relation ->
                    redirectEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && methodEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.REDIRECTS_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            Fact errorEndpoint = endpoints.stream().filter(fact -> "/fixture/error".equals(fact.attributes().get(
                    MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            Fact failureEndpoint = endpoints.stream().filter(fact -> "/fixture/failure".equals(fact.attributes().get(
                    MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertFalse(analysis.relations().stream().anyMatch(relation ->
                    failureEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && errorEndpoint.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.ERROR_DISPATCHES_TO.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            Fact blockedEndpoint = endpoints.stream().filter(fact -> "/fixture/blocked/target".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.PATH))).findFirst().orElseThrow();
            assertFalse(analysis.relations().stream().anyMatch(relation ->
                    blockedEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                            .equals(relation.sourceKey()) && blockedEndpoint.subjectKey().equals(relation.targetKey())
                            && "EXECUTES_HANDLER".equals(relation.attributes().get(
                                    MapInBootConstants.RelationAttribute.RELATION_KIND))));
            assertTrue(framework.stream().anyMatch(fact -> "FILTER_CHAIN_CONTINUE_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))
                    && EducationFixtureConfiguration.ConditionalFilter.class.getName().equals(
                            fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DECLARING_CLASS))));
            assertTrue(framework.stream().anyMatch(fact -> "ERROR_DISPATCH_POSSIBLE".equals(
                    fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))
                    && EducationFixtureConfiguration.ConditionalFilter.class.getName().equals(
                            fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DECLARING_CLASS))));
            assertEquals(0, Counters.handlers.get());
            assertEquals(0, Counters.terminatingFilterHandlers.get());

            Map<String, String> unresolvedAttributes = new java.util.TreeMap<>(directEndpoint.attributes());
            unresolvedAttributes.remove(MapInBootConstants.FrameworkObjectAttribute.HANDLER_CANONICAL_BEAN_NAME);
            Fact unresolvedEndpoint = new Fact(directEndpoint.id(), directEndpoint.type(), directEndpoint.subjectKey(),
                    unresolvedAttributes, directEndpoint.evidenceIds());
            List<Fact> unresolvedFacts = collected.facts().stream().map(fact -> fact == directEndpoint
                    ? unresolvedEndpoint : fact).toList();
            CollectionReport unresolvedCollection = new CollectionReport(unresolvedFacts, collected.evidence(),
                    collected.statusByAdapter(), collected.diagnostics());
            AnalysisReport unresolvedAnalysis = new AnalysisProvider().execute(
                    new AnalysisContext(unresolvedCollection, serviceId), List.of(new MvcBoundaryAnalysisAdapter()));
            assertEquals(AnalysisStatus.PARTIAL, unresolvedAnalysis.statusByAdapter().get(
                    MapInBootConstants.AdapterId.STARTER_MVC_BOUNDARY));
            assertFalse(unresolvedAnalysis.relations().stream().anyMatch(relation ->
                    directHandler.equals(relation.sourceKey()) && controllerBean.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.HANDLES.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));

            CollectionReport missingStatusCollection = new CollectionReport(collected.facts(), collected.evidence(),
                    Map.of(), collected.diagnostics());
            AnalysisReport missingStatusAnalysis = new AnalysisProvider().execute(
                    new AnalysisContext(missingStatusCollection, serviceId), List.of(new MvcBoundaryAnalysisAdapter()));
            assertEquals(AnalysisStatus.PARTIAL, missingStatusAnalysis.statusByAdapter().get(
                    MapInBootConstants.AdapterId.STARTER_MVC_BOUNDARY));
            assertTrue(missingStatusAnalysis.diagnostics().stream().anyMatch(diagnostic ->
                    diagnostic.summary().contains("수집 상태 부재")));

            Map<String, AnalysisStatus> partialStatuses = new java.util.TreeMap<>(collected.statusByAdapter());
            partialStatuses.put(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING, AnalysisStatus.PARTIAL);
            CollectionReport partialCollection = new CollectionReport(collected.facts(), collected.evidence(),
                    partialStatuses, collected.diagnostics());
            AnalysisReport partialAnalysis = new AnalysisProvider().execute(
                    new AnalysisContext(partialCollection, serviceId), List.of(new MvcBoundaryAnalysisAdapter()));
            assertEquals(AnalysisStatus.PARTIAL, partialAnalysis.statusByAdapter().get(
                    MapInBootConstants.AdapterId.STARTER_MVC_BOUNDARY));
            assertTrue(partialAnalysis.relations().stream().anyMatch(relation ->
                    directHandler.equals(relation.sourceKey()) && controllerBean.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.HANDLES.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));

            var graph = new GraphBuilder().build(serviceId, analysis);
            CollectionReport repeated = new CollectionProvider().execute(collectionContext, collectors);
            AnalysisReport repeatedAnalysis = new AnalysisProvider().execute(
                    new AnalysisContext(repeated, serviceId),
                    List.of(new MvcBoundaryAnalysisAdapter(), new ServletStructureAnalysisAdapter(),
                            new ScopeLifecycleAnalysisAdapter()));
            var repeatedGraph = new GraphBuilder().build(serviceId, repeatedAnalysis);
            assertEquals(new GraphFingerprintGenerator().generate(graph),
                    new GraphFingerprintGenerator().generate(repeatedGraph));
            assertEquals(AnalysisStatus.READY, analysis.statusByAdapter().get(
                    MapInBootConstants.AdapterId.STARTER_MVC_BOUNDARY));
        }
    }

    @Test
    // 이미 등록된 HandlerMethod 객체의 실제 Bean 등록명 연결
    void mvcBoundaryMatchesResolvedHandlerObjectWithoutCreatingTheBean() throws Exception {
        Counters.reset();
        try (ConfigurableApplicationContext context = start()) {
            ManualHandler handler = new ManualHandler();
            context.getBeanFactory().registerSingleton("manualMvcHandler", handler);
            org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping mapping =
                    context.getBean(org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping.class);
            var requestMapping = org.springframework.web.servlet.mvc.method.RequestMappingInfo.paths(
                            "/fixture/manual-object")
                    .methods(org.springframework.web.bind.annotation.RequestMethod.GET)
                    .options(mapping.getBuilderConfiguration())
                    .build();
            mapping.registerMapping(requestMapping, handler, ManualHandler.class.getDeclaredMethod("handle"));

            String serviceId = "mvc-handler-object-host";
            CollectionContext collectionContext = new CollectionContext(context, serviceId, "instance");
            CollectionReport collected = new CollectionProvider().execute(collectionContext, List.of(
                    new BeanRegistrationCollectorAdapter(), new EndpointMappingCollectorAdapter()));
            Fact endpoint = collected.facts().stream().filter(fact ->
                            MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())
                                    && "/fixture/manual-object".equals(fact.attributes().get(
                                            MapInBootConstants.FactAttribute.PATH)))
                    .findFirst().orElseThrow();
            Fact bean = collected.facts().stream().filter(fact ->
                            MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(fact.attributes()
                                    .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                                    && "manualMvcHandler".equals(fact.attributes().get(
                                            MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                    .findFirst().orElseThrow();
            assertEquals("manualMvcHandler", endpoint.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.HANDLER_CANONICAL_BEAN_NAME));

            AnalysisReport analysis = new AnalysisProvider().execute(new AnalysisContext(collected, serviceId),
                    List.of(new MvcBoundaryAnalysisAdapter()));
            assertTrue(analysis.relations().stream().anyMatch(relation ->
                    endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER).equals(relation.sourceKey())
                            && bean.subjectKey().equals(relation.targetKey())
                            && MapInBootConstants.FrameworkRelationKind.HANDLES.equals(relation.attributes()
                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            assertEquals(0, handler.invocations.get());
        }
    }

    @Test
    void mvcBoundaryFactsKeepSameControllerRegistrationsSeparateAcrossDispatchers() {
        try (ConfigurableApplicationContext context = start()) {
            ServletContext servletContext = servletContext(context);
            try (AnnotationConfigWebApplicationContext child = new AnnotationConfigWebApplicationContext();
                 AnnotationConfigWebApplicationContext sharedChild = new AnnotationConfigWebApplicationContext()) {
                child.setId("education-child-mvc");
                child.setParent(context);
                child.setServletContext(servletContext);
                child.register(EducationFixtureConfiguration.ChildMvcConfiguration.class);
                child.refresh();
                sharedChild.setId("education-child-mvc-shared-handler");
                sharedChild.setParent(context);
                sharedChild.setServletContext(servletContext);
                sharedChild.register(EducationFixtureConfiguration.InheritedChildMvcConfiguration.class);
                sharedChild.refresh();
                String childAttribute = FrameworkServlet.SERVLET_CONTEXT_PREFIX + "education-child";
                String sharedChildAttribute = FrameworkServlet.SERVLET_CONTEXT_PREFIX + "education-child-shared-handler";
                servletContext.setAttribute(childAttribute, child);
                servletContext.setAttribute(sharedChildAttribute, sharedChild);
                try {
                    String serviceId = "mvc-dispatcher-contexts";
                    CollectionContext collectionContext = new CollectionContext(context, serviceId, "instance");
                    CollectionReport collected = new CollectionProvider().execute(collectionContext, List.of(
                            new BeanRegistrationCollectorAdapter(), new EndpointMappingCollectorAdapter()));
                    AnalysisReport analysis = new AnalysisProvider().execute(
                            new AnalysisContext(collected, serviceId), List.of(new MvcBoundaryAnalysisAdapter()));
                    List<Fact> beans = collected.facts().stream().filter(fact ->
                                    MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(fact.attributes()
                                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                                            && "viewFixtureController".equals(fact.attributes().get(
                                                    MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                            .toList();
                    assertEquals(2, beans.stream().map(fact -> fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID)).distinct().count());
                    Fact directErrorBean = collected.facts().stream().filter(fact ->
                                    MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(fact.attributes()
                                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                                            && "directErrorController".equals(fact.attributes().get(
                                                    MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                            .findFirst().orElseThrow();
                    Fact directErrorMapping = collected.facts().stream().filter(fact ->
                                    MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())
                                            && "/error".equals(fact.attributes().get(
                                                    MapInBootConstants.FactAttribute.PATH)))
                            .findFirst().orElseThrow();
                    assertEquals(directErrorBean.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID),
                            directErrorMapping.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.HANDLER_BEAN_CONTEXT_ID));
                    String childContextId = directErrorBean.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID);
                    Fact parentResolver = collected.facts().stream().filter(fact ->
                                    MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(fact.attributes()
                                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                                            && "fixtureViewResolver".equals(fact.attributes().get(
                                                    MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                            .findFirst().orElseThrow();
                    Fact childViewEndpoint = collected.facts().stream().filter(fact ->
                                    MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())
                                            && "/fixture/view".equals(fact.attributes().get(
                                                    MapInBootConstants.FactAttribute.PATH))
                                            && childContextId.equals(fact.attributes().get(
                                                    MapInBootConstants.FrameworkObjectAttribute.HANDLER_BEAN_CONTEXT_ID)))
                            .findFirst().orElseThrow();
                    Fact childLogicalView = collected.facts().stream().filter(fact ->
                                    MapInBootConstants.FrameworkObjectKind.LOGICAL_VIEW.equals(fact.attributes()
                                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                                            && childContextId.equals(fact.attributes().get(
                                                    MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))
                                            && childViewEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                                                    .equals(fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)))
                            .findFirst().orElseThrow();
                    assertTrue(childLogicalView.attributes().entrySet().stream().anyMatch(entry ->
                            entry.getKey().endsWith(".registrationName")
                                    && "fixtureViewResolver".equals(entry.getValue())
                                    && parentResolver.attributes().get(
                                            MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID).equals(
                                                    childLogicalView.attributes().get(entry.getKey().replace(
                                                            "registrationName", "viewResolverContextId")))));
                    assertTrue(collected.facts().stream().anyMatch(fact ->
                            MapInBootConstants.FrameworkObjectKind.JSP_PAGE.equals(fact.attributes()
                                    .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                                    && childContextId.equals(fact.attributes().get(
                                            MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))
                                    && childViewEndpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER)
                                            .equals(fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                                    && "/WEB-INF/jsp/fixture.jsp".equals(fact.attributes().get(
                                            MapInBootConstants.FrameworkObjectAttribute.RESOURCE_PATH))));
                    List<Fact> inheritedEndpoints = collected.facts().stream().filter(fact ->
                                    MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())
                                            && "/fixture/inherited-view".equals(fact.attributes().get(
                                                    MapInBootConstants.FactAttribute.PATH)))
                            .toList();
                    assertEquals(2, inheritedEndpoints.size());
                    assertEquals(2, inheritedEndpoints.stream().map(fact -> fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.HANDLER_BEAN_CONTEXT_ID)).distinct().count());
                    for (Fact endpoint : inheritedEndpoints) {
                        String handlerName = endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
                        assertTrue(handlerName.contains("InheritedViewFixtureController#inheritedView"));
                        String codeLocation = endpoint.attributes().get(
                                MapInBootConstants.FrameworkObjectAttribute.HANDLER_CODE_LOCATION);
                        assertTrue(codeLocation.contains("BaseInheritedViewFixtureController#inheritedView"));
                        assertCodeEvidence(collected, handlerName, endpoint, "inherited-fixture", "inheritedModelName",
                                codeLocation);
                    }
                    assertInheritedCodeMethod(collected, "/fixture/default-view", "DefaultViewFixtureContract#defaultView",
                            "default-fixture", "defaultModelName");
                    assertInheritedCodeMethod(collected, "/fixture/bridge-view",
                            "InheritedViewFixtureController#bridgeView", "bridge-fixture", "bridgeModelName");
                    assertFalse(analysis.relations().stream().anyMatch(relation ->
                            directErrorMapping.subjectKey().equals(relation.targetKey())
                                    && MapInBootConstants.FrameworkRelationKind.ERROR_DISPATCHES_TO.equals(
                                            relation.attributes().get(
                                                    MapInBootConstants.RelationAttribute.RELATION_KIND))));
                    String handler = collected.facts().stream().filter(fact ->
                                    MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())
                                            && "/fixture/view".equals(fact.attributes().get(
                                                    MapInBootConstants.FactAttribute.PATH)))
                            .map(fact -> fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                            .findFirst().orElseThrow();
                    Set<String> handledBeans = analysis.relations().stream().filter(relation ->
                                    handler.equals(relation.sourceKey())
                                            && MapInBootConstants.FrameworkRelationKind.HANDLES.equals(relation.attributes()
                                                    .get(MapInBootConstants.RelationAttribute.RELATION_KIND)))
                            .map(com.mapinboot.core.evidence.Relation::targetKey)
                            .collect(java.util.stream.Collectors.toSet());
                    assertEquals(2, handledBeans.size());
                    assertEquals(beans.stream().map(Fact::subjectKey).collect(java.util.stream.Collectors.toSet()),
                            handledBeans);
                } finally {
                    servletContext.removeAttribute(childAttribute);
                    servletContext.removeAttribute(sharedChildAttribute);
                }
            }
        }
    }

    private void assertInheritedCodeMethod(CollectionReport report, String path, String sourceMethod,
                                           String viewName, String modelName) {
        List<Fact> endpoints = report.facts().stream().filter(fact ->
                        MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())
                                && path.equals(fact.attributes().get(MapInBootConstants.FactAttribute.PATH)))
                .toList();
        assertEquals(2, endpoints.size());
        for (Fact endpoint : endpoints) {
            String handler = endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
            String codeLocation = endpoint.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.HANDLER_CODE_LOCATION);
            assertTrue(handler.contains("InheritedViewFixtureController#"));
            assertTrue(codeLocation.contains(sourceMethod));
            assertCodeEvidence(report, handler, endpoint, viewName, modelName, codeLocation);
        }
    }

    private void assertCodeEvidence(CollectionReport report, String handler, Fact endpoint,
                                    String viewName, String modelName, String codeLocation) {
        String ownerContext = endpoint.attributes().get(
                MapInBootConstants.FrameworkObjectAttribute.HANDLER_BEAN_CONTEXT_ID);
        Fact view = report.facts().stream().filter(fact ->
                        MapInBootConstants.FrameworkObjectKind.LOGICAL_VIEW.equals(fact.attributes()
                                .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                                && ownerContext.equals(fact.attributes().get(
                                        MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))
                                && handler.equals(fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                                && viewName.equals(fact.attributes().get(
                                        MapInBootConstants.FrameworkObjectAttribute.VIEW_NAME)))
                .findFirst().orElseThrow();
        Fact model = report.facts().stream().filter(fact ->
                        MapInBootConstants.FrameworkObjectKind.MODEL_ATTRIBUTE.equals(fact.attributes()
                                .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                                && ownerContext.equals(fact.attributes().get(
                                        MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID))
                                && handler.equals(fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                                && modelName.equals(fact.attributes().get(
                                        MapInBootConstants.FrameworkObjectAttribute.DECLARED_NAME)))
                .findFirst().orElseThrow();
        assertTrue(report.evidence().stream().anyMatch(item -> view.evidenceIds().contains(item.id())
                && item.location().contains(codeLocation)));
        assertTrue(report.evidence().stream().anyMatch(item -> model.evidenceIds().contains(item.id())
                && item.location().contains(codeLocation)));
    }

    @Test
    void servletRegistrationPreservesEveryMappingKindIncludingEmpty() {
        ServletRegistration registration = (ServletRegistration) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {ServletRegistration.class}, (proxy, method, arguments) -> {
                    if (method.getName().equals("getClassName")) return EducationFixtureConfiguration.FixtureServlet.class.getName();
                    if (method.getName().equals("getMappings")) {
                        return Set.of("", "*.do", "/", "/exact", "/path/*");
                    }
                    return null;
                });
        ServletContext servletContext = (ServletContext) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {ServletContext.class}, (proxy, method, arguments) -> {
                    if (method.getName().equals("getContextPath")) return "/fixture-app";
                    if (method.getName().equals("getServletRegistrations")) return Map.of("fixtureMappingKinds", registration);
                    return null;
                });
        try (ConfigurableApplicationContext context = start()) {
            WebApplicationContext applicationContext = (WebApplicationContext) Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class<?>[] {WebApplicationContext.class}, (proxy, method, arguments) -> {
                        return switch (method.getName()) {
                            case "getServletContext" -> servletContext;
                            case "getClassLoader" -> context.getClassLoader();
                            case "getId" -> context.getId();
                            case "getParent" -> null;
                            default -> null;
                        };
                    });
            CollectionResult result = new ServletRegistrationCollectorAdapter().collect(
                    new CollectionContext(applicationContext, "servlet-mapping-kinds", "instance"));
            Fact registrationFact = frameworkFact(result.facts(),
                    MapInBootConstants.FrameworkObjectKind.SERVLET_REGISTRATION, "fixtureMappingKinds");

            assertEquals("/fixture-app", frameworkFact(result.facts(),
                    MapInBootConstants.FrameworkObjectKind.SERVLET_CONTEXT, null).attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.CONTEXT_PATH));
            assertEquals(5, mappings(registrationFact).size());
            assertEquals("EMPTY", mappingKind(registrationFact, ""));
            assertEquals("EXTENSION", mappingKind(registrationFact, "*.do"));
            assertEquals("DEFAULT", mappingKind(registrationFact, "/"));
            assertEquals("EXACT", mappingKind(registrationFact, "/exact"));
            assertEquals("PATH", mappingKind(registrationFact, "/path/*"));
            assertEquals(AnalysisStatus.READY, result.status());
            assertEquals(4, result.facts().stream().filter(fact ->
                    MapInBootConstants.FactType.SERVLET_REGISTRATION.equals(fact.type())).count());
        }
    }

    private Fact frameworkFact(List<Fact> facts, String kind, String registrationName) {
        return facts.stream().filter(fact -> kind.equals(fact.attributes()
                        .get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                .filter(fact -> registrationName == null || registrationName.equals(fact.attributes()
                        .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                .findFirst().orElseThrow();
    }

    private List<String> mappings(Fact fact) {
        return mappingValues(fact, MapInBootConstants.FrameworkObjectAttribute.MAPPING_PREFIX);
    }

    private List<String> mappingsList(Fact fact) {
        return mappings(fact);
    }

    private List<String> mappingKinds(Fact fact) {
        return mappingValues(fact, MapInBootConstants.FrameworkObjectAttribute.MAPPING_KIND_PREFIX);
    }

    private List<String> mappingValues(Fact fact, String prefix) {
        int count = Integer.parseInt(fact.attributes().get(
                MapInBootConstants.FrameworkObjectAttribute.MAPPING_COUNT));
        return java.util.stream.IntStream.range(0, count)
                .mapToObj(index -> fact.attributes().get(prefix + index)).toList();
    }

    private String mappingKind(Fact fact, String mapping) {
        int count = Integer.parseInt(fact.attributes().get(
                MapInBootConstants.FrameworkObjectAttribute.MAPPING_COUNT));
        for (int index = 0; index < count; index++) {
            if (mapping.equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.MAPPING_PREFIX + index))) {
                return fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.MAPPING_KIND_PREFIX + index);
            }
        }
        return null;
    }

    private void assertUsage(List<Fact> facts, String operation, String scope,
                             String name, String status) {
        assertTrue(facts.stream().anyMatch(fact -> operation.equals(fact.attributes()
                        .get(MapInBootConstants.FactAttribute.OPERATION))
                && scope.equals(fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_SCOPE))
                && name.equals(fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_NAME))
                && status.equals(fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS))));
    }

    @Test
    // Parent와 Child의 동일 이름 등록 및 상속된 단일 인스턴스 검증
    void parentAndChildContextsDistinguishOwnershipAndShareParentRegistration() {
        try (AnnotationConfigApplicationContext parent = new AnnotationConfigApplicationContext()) {
            parent.registerBean("fixtureCollision", ContextMarker.class, () -> new ContextMarker("parent"));
            parent.registerBean("fixtureShared", ContextMarker.class, () -> new ContextMarker("shared"));
            parent.refresh();

            try (AnnotationConfigApplicationContext child = new AnnotationConfigApplicationContext()) {
                child.setParent(parent);
                child.registerBean("fixtureCollision", ContextMarker.class, () -> new ContextMarker("child"));
                child.refresh();

                assertEquals("parent", parent.getBean("fixtureCollision", ContextMarker.class).name());
                assertEquals("child", child.getBean("fixtureCollision", ContextMarker.class).name());
                assertTrue(child.containsLocalBean("fixtureCollision"));
                assertFalse(child.containsLocalBean("fixtureShared"));
                assertEquals(parent.getBean("fixtureShared"), child.getBean("fixtureShared"));
            }
        }
    }

    @Test
    // 활성 SDK 분석 중 애플리케이션 동작 경계 비침범 검증
    void enabledBootstrapDoesNotInvokeApplicationIoOrActivateRuntimeBeans() throws Exception {
        Counters.reset();
        IoBoundaryCounters.reset();
        AtomicInteger outboundHttpSelections = new AtomicInteger();
        ProxySelector previousSelector = ProxySelector.getDefault();
        ProxySelector.setDefault(new ProxySelector() {
            @Override
            public List<java.net.Proxy> select(URI uri) {
                if ("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme())) {
                    outboundHttpSelections.incrementAndGet();
                }
                return List.of(java.net.Proxy.NO_PROXY);
            }

            @Override
            public void connectFailed(URI uri, java.net.SocketAddress address, IOException exception) {
            }
        });

        try {
            try (ConfigurableApplicationContext baseline = start(false, IoBoundaryConfiguration.class)) {
                assertEquals(0, IoBoundaryCounters.jdbcConnections.get());
                assertEquals(0, IoBoundaryCounters.jdbcStatements.get());
                assertEquals(0, IoBoundaryCounters.jdbcExecutions.get());
                assertEquals(0, IoBoundaryCounters.repositoryCalls.get());
                assertEquals(0, outboundHttpSelections.get());
                assertEquals(0, Counters.handlers.get());
                assertEquals(0, Counters.requestInitialized.get());
                assertEquals(0, Counters.lazyBeans.get());
                assertEquals(0, Counters.prototypes.get());
                assertEquals(0, Counters.factoryBeans.get());
                assertEquals(0, Counters.factoryProducts.get());
                assertEquals(0, Counters.scopedTargets.get());
            }
            Counters.reset();
            IoBoundaryCounters.reset();
            outboundHttpSelections.set(0);
            try (ConfigurableApplicationContext context = start(true, IoBoundaryConfiguration.class)) {
                MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
                awaitAnalysis(bootstrap);
                assertNull(bootstrap.failureCode());
                assertNotNull(bootstrap.analysisReport());

                assertEquals(0, IoBoundaryCounters.jdbcConnections.get());
                assertEquals(0, IoBoundaryCounters.jdbcStatements.get());
                assertEquals(0, IoBoundaryCounters.jdbcExecutions.get());
                assertEquals(0, IoBoundaryCounters.repositoryCalls.get());
                assertEquals(0, outboundHttpSelections.get());
                assertEquals(0, Counters.handlers.get());
                assertEquals(0, Counters.requestInitialized.get());
                assertEquals(0, Counters.lazyBeans.get());
                assertEquals(0, Counters.prototypes.get());
                assertEquals(0, Counters.factoryBeans.get());
                assertEquals(0, Counters.factoryProducts.get());
                assertEquals(0, Counters.scopedTargets.get());

                DataSource dataSource = context.getBean("c9ProbeDataSource", DataSource.class);
                try (Connection connection = dataSource.getConnection();
                     PreparedStatement statement = connection.prepareStatement("select 1")) {
                    statement.execute();
                }
                context.getBean("c9ProbeRepository", IoBoundaryRepository.class).read();
                context.getBean("fixtureLazyBean");
                context.getBean("&fixtureLazyFactory");
                context.getBean("fixtureLazyFactory");
                context.getBean("fixturePrototype");

                int port = ((ServletWebServerApplicationContext) context).getWebServer().getPort();
                Map<String, String> continueHeader = Map.of("X-Fixture-Continue", "yes");
                assertEquals(200, request(port, "/fixture-app/fixture/conditional/target", "GET", continueHeader).status());
                assertEquals(200, request(port, "/fixture-app/fixture/scope/request", "GET", continueHeader).status());

                assertEquals(1, IoBoundaryCounters.jdbcConnections.get());
                assertEquals(1, IoBoundaryCounters.jdbcStatements.get());
                assertEquals(1, IoBoundaryCounters.jdbcExecutions.get());
                assertEquals(1, IoBoundaryCounters.repositoryCalls.get());
                assertTrue(outboundHttpSelections.get() > 0);
                assertTrue(Counters.handlers.get() > 0);
                assertTrue(Counters.requestInitialized.get() > 0);
                assertEquals(1, Counters.lazyBeans.get());
                assertEquals(1, Counters.factoryBeans.get());
                assertEquals(1, Counters.factoryProducts.get());
                assertEquals(1, Counters.prototypes.get());
                assertTrue(Counters.scopedTargets.get() > 0);
            }
        } finally {
            ProxySelector.setDefault(previousSelector);
        }
    }

    private ConfigurableApplicationContext start() {
        return start(false);
    }

    private ConfigurableApplicationContext start(boolean sdkEnabled, Class<?>... additionalSources) {
        Class<?>[] primarySources = new Class<?>[additionalSources.length + 1];
        primarySources[0] = EducationFixtureConfiguration.Application.class;
        System.arraycopy(additionalSources, 0, primarySources, 1, additionalSources.length);
        SpringApplication application = new SpringApplication(primarySources);
        application.setWebApplicationType(WebApplicationType.SERVLET);
        application.setDefaultProperties(Map.of(
                "spring.application.name", "education-framework-fixture",
                "spring.main.banner-mode", "off",
                "spring.main.lazy-initialization", "false",
                "server.port", "0",
                "server.servlet.context-path", "/fixture-app",
                "server.error.path", "/fixture/error",
                "mapinboot.enabled", Boolean.toString(sdkEnabled),
                "mapinboot.snapshot.directory", temporaryDirectory.resolve("snapshots").toString(),
                "logging.level.root", "OFF"));
        return application.run();
    }

    // 실제 Bootstrap 완료 또는 실패 결과 대기
    private void awaitAnalysis(MapInBootBootstrap bootstrap) throws InterruptedException {
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10);
        while (bootstrap.analysisReport() == null && bootstrap.failureCode() == null && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
    }

    private jakarta.servlet.ServletContext servletContext(ConfigurableApplicationContext context) {
        return ((WebApplicationContext) context).getServletContext();
    }

    private HttpResult request(int port, String path, String method, Map<String, String> headers) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) URI.create("http://127.0.0.1:" + port + path)
                .toURL().openConnection();
        connection.setConnectTimeout(2000);
        connection.setReadTimeout(2000);
        connection.setRequestMethod(method);
        connection.setInstanceFollowRedirects(false);
        headers.forEach(connection::setRequestProperty);
        int status = connection.getResponseCode();
        var stream = status < 400 ? connection.getInputStream() : connection.getErrorStream();
        String body = stream == null ? "" : new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        HttpResult result = new HttpResult(status, body, connection.getContentType(),
                connection.getHeaderField("X-Fixture-Request"), connection.getHeaderField("Location"));
        connection.disconnect();
        return result;
    }

    private record HttpResult(int status, String body, String contentType, String requestUriHeader, String location) {
        String header(String name) {
            return switch (name) {
                case "X-Fixture-Request" -> requestUriHeader;
                case "Location" -> location;
                default -> null;
            };
        }
    }

    private record ContextMarker(String name) {
    }

    private record ManualBean() {
    }

    private static final class IoBoundaryCounters {
        private static final AtomicInteger jdbcConnections = new AtomicInteger();
        private static final AtomicInteger jdbcStatements = new AtomicInteger();
        private static final AtomicInteger jdbcExecutions = new AtomicInteger();
        private static final AtomicInteger repositoryCalls = new AtomicInteger();

        private static void reset() {
            jdbcConnections.set(0);
            jdbcStatements.set(0);
            jdbcExecutions.set(0);
            repositoryCalls.set(0);
        }
    }

    @org.springframework.context.annotation.Configuration(proxyBeanMethods = false)
    static class IoBoundaryConfiguration {
        @org.springframework.context.annotation.Bean
        DataSource c9ProbeDataSource() {
            return (DataSource) Proxy.newProxyInstance(DataSource.class.getClassLoader(),
                    new Class<?>[]{DataSource.class}, (proxy, method, arguments) -> {
                        if (method.getName().equals("getConnection")) {
                            IoBoundaryCounters.jdbcConnections.incrementAndGet();
                            return connectionProxy();
                        }
                        if (method.getName().equals("isWrapperFor")) return false;
                        if (method.getName().equals("unwrap")) throw new SQLException("No wrapped type");
                        return primitiveDefault(method.getReturnType());
                    });
        }

        @org.springframework.context.annotation.Bean
        IoBoundaryRepository c9ProbeRepository() {
            return () -> IoBoundaryCounters.repositoryCalls.incrementAndGet();
        }

        private static Connection connectionProxy() {
            return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                    new Class<?>[]{Connection.class}, (proxy, method, arguments) -> {
                        if (method.getName().equals("prepareStatement")) {
                            IoBoundaryCounters.jdbcStatements.incrementAndGet();
                            return statementProxy(PreparedStatement.class);
                        }
                        if (method.getName().equals("createStatement")) {
                            IoBoundaryCounters.jdbcStatements.incrementAndGet();
                            return statementProxy(Statement.class);
                        }
                        if (method.getName().equals("isClosed")) return false;
                        return primitiveDefault(method.getReturnType());
                    });
        }

        private static Object statementProxy(Class<?> statementType) {
            return Proxy.newProxyInstance(statementType.getClassLoader(), new Class<?>[]{statementType},
                    (proxy, method, arguments) -> {
                        if (method.getName().startsWith("execute")) {
                            IoBoundaryCounters.jdbcExecutions.incrementAndGet();
                        }
                        return primitiveDefault(method.getReturnType());
                    });
        }

        private static Object primitiveDefault(Class<?> type) {
            if (!type.isPrimitive()) return null;
            if (type == boolean.class) return false;
            if (type == int.class) return 0;
            if (type == long.class) return 0L;
            if (type == float.class) return 0F;
            if (type == double.class) return 0D;
            if (type == short.class) return (short) 0;
            if (type == byte.class) return (byte) 0;
            if (type == char.class) return '\0';
            return null;
        }
    }

    @FunctionalInterface
    interface IoBoundaryRepository {
        void read();
    }

    static final class ManualHandler {
        private final java.util.concurrent.atomic.AtomicInteger invocations = new java.util.concurrent.atomic.AtomicInteger();

        String handle() {
            invocations.incrementAndGet();
            return "manual";
        }
    }
}
