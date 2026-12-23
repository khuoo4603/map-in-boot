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
import com.mapinboot.starter.analyzer.ServletStructureAnalysisAdapter;
import com.mapinboot.starter.collector.BeanRegistrationCollectorAdapter;
import com.mapinboot.starter.collector.ServletFilterCollectorAdapter;
import com.mapinboot.starter.collector.ServletListenerCollectorAdapter;
import com.mapinboot.starter.collector.ServletRegistrationCollectorAdapter;
import jakarta.servlet.FilterRegistration;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRegistration;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URI;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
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
            assertEquals("UNKNOWN", dispatcher.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.LOAD_ON_STARTUP));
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
                                    .get(MapInBootConstants.FrameworkObjectAttribute.ATTRIBUTE_SCOPE))));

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

    private ConfigurableApplicationContext start() {
        SpringApplication application = new SpringApplication(EducationFixtureConfiguration.Application.class);
        application.setWebApplicationType(WebApplicationType.SERVLET);
        application.setDefaultProperties(Map.of(
                "spring.application.name", "education-framework-fixture",
                "spring.main.banner-mode", "off",
                "spring.main.lazy-initialization", "false",
                "server.port", "0",
                "server.servlet.context-path", "/fixture-app",
                "server.error.path", "/fixture/error",
                "mapinboot.enabled", "false",
                "mapinboot.snapshot.directory", temporaryDirectory.resolve("snapshots").toString(),
                "logging.level.root", "OFF"));
        return application.run();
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
}
