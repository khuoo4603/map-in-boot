package com.mapinboot.starter.education;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.aop.TargetSource;
import org.springframework.beans.factory.ObjectFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletListenerRegistrationBean;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.DependsOn;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Primary;
import org.springframework.context.annotation.Scope;
import org.springframework.context.annotation.ScopedProxyMode;
import org.springframework.core.Ordered;
import org.springframework.context.support.SimpleThreadScope;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.view.InternalResourceViewResolver;

// C2 독립 컨테이너·HTTP 기대값을 제공하는 시험용 애플리케이션
final class EducationFixtureConfiguration {
    private EducationFixtureConfiguration() {
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration(excludeName = {
            "org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration",
            "org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration",
            "org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterAutoConfiguration",
            "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration"
    })
    @Import({Beans.class, StereotypeBean.class, ConstructorInjectedConsumer.class,
            ImplicitConstructorConsumer.class, OverloadedInjectionConsumer.class})
    static class Application {
    }

    @org.springframework.stereotype.Component("fixtureStereotype")
    static final class StereotypeBean {
    }

    @org.springframework.stereotype.Component("fixtureConstructorInjected")
    static final class ConstructorInjectedConsumer {
        private final FixtureDependency dependency;

        @org.springframework.beans.factory.annotation.Autowired
        ConstructorInjectedConsumer(FixtureDependency dependency) {
            this.dependency = dependency;
        }

        FixtureDependency dependency() {
            return dependency;
        }
    }

    @org.springframework.stereotype.Component("fixtureImplicitConstructor")
    static final class ImplicitConstructorConsumer {
        private final FixtureService service;

        ImplicitConstructorConsumer(FixtureService service) {
            this.service = service;
        }

        FixtureService service() {
            return service;
        }
    }

    @org.springframework.stereotype.Component("fixtureOverloadedInjection")
    static final class OverloadedInjectionConsumer {
        @org.springframework.beans.factory.annotation.Autowired(required = false)
        void configure(FixtureDependency dependency) {
        }

        @org.springframework.beans.factory.annotation.Autowired(required = false)
        void configure(FixtureService dependency) {
        }
    }

    @org.springframework.stereotype.Component("fixtureUnregisteredStereotype")
    static final class UnregisteredStereotypeBean {
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    static class Beans {
        @Bean(name = {"fixturePrimary", "fixturePrimaryAlias"})
        @Primary
        FixtureDependency fixturePrimary() {
            return new FixtureDependency("primary");
        }

        @Bean("fixtureSecondary")
        FixtureDependency fixtureSecondary() {
            return new FixtureDependency("secondary");
        }

        @Bean("fixtureExplicitSingleton")
        @Scope("singleton")
        ExplicitScopeBean explicitSingletonBean() {
            return new ExplicitScopeBean();
        }

        @Bean("fixtureConstructorConsumer")
        ConstructorConsumer constructorConsumer(FixtureDependency fixturePrimary) {
            return new ConstructorConsumer(fixturePrimary);
        }

        @Bean("fixtureFieldConsumer")
        FieldConsumer fieldConsumer() {
            return new FieldConsumer();
        }

        @Bean("fixtureOptionalFieldConsumer")
        OptionalFieldConsumer optionalFieldConsumer() {
            return new OptionalFieldConsumer();
        }

        @Bean("fixtureSetterConsumer")
        SetterConsumer setterConsumer() {
            return new SetterConsumer();
        }

        @Bean("fixtureFactoryConsumer")
        FactoryConsumer factoryConsumer(@org.springframework.beans.factory.annotation.Qualifier("fixtureSecondary")
                                        FixtureDependency fixtureSecondary) {
            return new FactoryConsumer(fixtureSecondary);
        }

        @Bean("fixtureAggregateConsumer")
        AggregateConsumer aggregateConsumer(List<FixtureDependency> dependencies,
                                            Optional<MissingDependency> optional,
                                            ObjectProvider<MissingDependency> provider) {
            return new AggregateConsumer(dependencies, optional, provider);
        }

        @Bean("fixtureAmbiguousOne")
        AmbiguousDependency ambiguousOne() {
            return new AmbiguousDependency("one");
        }

        @Bean("fixtureAmbiguousTwo")
        AmbiguousDependency ambiguousTwo() {
            return new AmbiguousDependency("two");
        }

        @Bean("fixtureAmbiguousConsumer")
        @Lazy
        AmbiguousConsumer ambiguousConsumer(AmbiguousDependency dependency) {
            return new AmbiguousConsumer(dependency);
        }

        @Bean("fixtureQualifierConflict")
        @Lazy
        AmbiguousConsumer qualifierConflict(
                @org.springframework.beans.factory.annotation.Qualifier("fixtureMissingQualifier")
                FixtureDependency dependency) {
            return new AmbiguousConsumer(new AmbiguousDependency(dependency.name()));
        }

        @Bean("fixtureFoundation")
        Foundation fixtureFoundation() {
            return new Foundation();
        }

        @Bean(name = "fixtureDependsOnOnly")
        @DependsOn("fixtureFoundation")
        Marker fixtureDependsOnOnly() {
            return new Marker();
        }

        @Bean("fixtureDisconnected")
        DisconnectedBean disconnectedBean() {
            return new DisconnectedBean();
        }

        @Bean(name = "fixtureApplicationEnvironment", autowireCandidate = false)
        org.springframework.core.env.Environment applicationEnvironment(
                org.springframework.core.env.Environment environment) {
            return environment;
        }

        @Bean("fixtureLazyBean")
        @Lazy
        LazyBean lazyBean() {
            return new LazyBean();
        }

        @Bean(name = "fixturePrototype", destroyMethod = "destroy")
        @Scope("prototype")
        PrototypeBean prototypeBean() {
            return new PrototypeBean();
        }

        @Bean(name = "fixtureLazyFactory")
        @Lazy
        CountingFactoryBean lazyFactory() {
            return new CountingFactoryBean();
        }

        @Bean("fixtureJdkProxy")
        ProxyContract jdkProxy() {
            ProxyFactory factory = new ProxyFactory(new ProxyTarget());
            factory.setInterfaces(ProxyContract.class);
            factory.setProxyTargetClass(false);
            return (ProxyContract) factory.getProxy();
        }

        @Bean("fixtureCglibProxy")
        ProxyTarget cglibProxy() {
            ProxyFactory factory = new ProxyFactory(new ProxyTarget());
            factory.setProxyTargetClass(true);
            return (ProxyTarget) factory.getProxy();
        }

        @Bean("fixtureCountingProxy")
        ProxyContract countingProxy() {
            ProxyFactory factory = new ProxyFactory();
            factory.setInterfaces(ProxyContract.class);
            factory.setTargetSource(new TargetSource() {
                @Override
                public Class<?> getTargetClass() {
                    return ProxyTarget.class;
                }

                @Override
                public boolean isStatic() {
                    return false;
                }

                @Override
                public Object getTarget() {
                    Counters.proxyTargetAccesses.incrementAndGet();
                    return new ProxyTarget();
                }

                @Override
                public void releaseTarget(Object target) {
                }
            });
            return (ProxyContract) factory.getProxy();
        }

        @Bean("fixtureRequestScoped")
        @Scope(value = WebApplicationContext.SCOPE_REQUEST, proxyMode = ScopedProxyMode.TARGET_CLASS)
        ScopedBean requestScopedBean() {
            return new ScopedBean("request");
        }

        @Bean("fixtureSessionScoped")
        @Scope(value = WebApplicationContext.SCOPE_SESSION, proxyMode = ScopedProxyMode.TARGET_CLASS)
        ScopedBean sessionScopedBean() {
            return new ScopedBean("session");
        }

        @Bean("fixtureRequestAttribute")
        @Scope(value = WebApplicationContext.SCOPE_REQUEST, proxyMode = ScopedProxyMode.TARGET_CLASS)
        ScopedAttribute requestAttribute() {
            return new ScopedAttribute("sharedAttribute", "request");
        }

        @Bean("fixtureSessionAttribute")
        @Scope(value = WebApplicationContext.SCOPE_SESSION, proxyMode = ScopedProxyMode.TARGET_CLASS)
        ScopedAttribute sessionAttribute() {
            return new ScopedAttribute("sharedAttribute", "session");
        }

        @Bean("fixtureApplicationScoped")
        @Scope(value = WebApplicationContext.SCOPE_APPLICATION, proxyMode = ScopedProxyMode.TARGET_CLASS)
        ScopedBean applicationScopedBean() {
            return new ScopedBean("application");
        }

        @Bean("fixtureCustomScoped")
        @Scope("fixture")
        ScopedBean customScopedBean() {
            return new ScopedBean("custom");
        }

        @Bean
        static BeanFactoryPostProcessor fixtureScopeRegistrar() {
            return beanFactory -> beanFactory.registerScope("fixture", new SimpleThreadScope());
        }

        @Bean(name = "fixtureLifecycle", initMethod = "initialize", destroyMethod = "destroy")
        LifecycleBean lifecycleBean() {
            return new LifecycleBean();
        }

        @Bean("fixtureLifecycleMetadata")
        @Lazy
        LifecycleMetadataBean lifecycleMetadataBean() {
            return new LifecycleMetadataBean();
        }

        @Bean("fixtureInferredClose")
        @Lazy
        InferredCloseBean inferredCloseBean() {
            return new InferredCloseBean();
        }

        @Bean(name = "fixtureSessionLifecycle", destroyMethod = "destroy")
        @Lazy
        @Scope(WebApplicationContext.SCOPE_SESSION)
        SessionLifecycleBean sessionLifecycleBean() {
            return new SessionLifecycleBean();
        }

        @Bean
        FrameworkFixtureController frameworkFixtureController(FixtureService service,
                                                               FixtureMapper mapper,
                                                               FixtureRepository repository,
                                                               @org.springframework.beans.factory.annotation.Qualifier("fixtureRequestScoped")
                                                               ScopedBean requestScoped,
                                                               @org.springframework.beans.factory.annotation.Qualifier("fixtureRequestAttribute")
                                                               ScopedAttribute requestAttribute,
                                                               @org.springframework.beans.factory.annotation.Qualifier("fixtureSessionAttribute")
                                                               ScopedAttribute sessionAttribute) {
            return new FrameworkFixtureController(service, mapper, repository, requestScoped,
                    requestAttribute, sessionAttribute);
        }

        @Bean
        PlainFixtureController plainFixtureController() {
            return new PlainFixtureController();
        }

        @Bean
        ViewFixtureController viewFixtureController() {
            return new ViewFixtureController();
        }

        @Bean("fixtureViewResolver")
        InternalResourceViewResolver fixtureViewResolver() {
            InternalResourceViewResolver resolver = new InternalResourceViewResolver();
            resolver.setPrefix("/WEB-INF/jsp/");
            resolver.setSuffix(".jsp");
            return resolver;
        }

        @Bean
        WebApiUsageFixture webApiUsageFixture() {
            return new WebApiUsageFixture();
        }

        @Bean
        FixtureService fixtureService() {
            return new FixtureService();
        }

        @Bean
        FixtureMapper fixtureMapper() {
            return new FixtureMapper() {
                @Override
                public String marker() {
                    return "mapper";
                }
            };
        }

        @Bean
        FixtureRepository fixtureRepository() {
            return new FixtureRepository() {
                @Override
                public String marker() {
                    return "repository";
                }
            };
        }

        @Bean
        ServletRegistrationBean<FixtureServlet> fixtureServletOne() {
            ServletRegistrationBean<FixtureServlet> registration =
                    new ServletRegistrationBean<>(new FixtureServlet(), "/fixture/raw/*", "/fixture/raw-alt/*");
            registration.setName("fixtureServletOne");
            registration.setLoadOnStartup(3);
            return registration;
        }

        @Bean
        ServletRegistrationBean<FixtureServlet> fixtureServletTwo() {
            ServletRegistrationBean<FixtureServlet> registration =
                    new ServletRegistrationBean<>(new FixtureServlet(), "/fixture/other/*");
            registration.setName("fixtureServletTwo");
            return registration;
        }

        @Bean
        FilterRegistrationBean<TraceFilter> fixtureUrlFilter() {
            FilterRegistrationBean<TraceFilter> registration =
                    new FilterRegistrationBean<>(new TraceFilter("url-filter"));
            registration.setName("fixtureUrlFilter");
            registration.addUrlPatterns("/fixture/*");
            registration.setDispatcherTypes(EnumSet.of(DispatcherType.REQUEST, DispatcherType.FORWARD,
                    DispatcherType.INCLUDE, DispatcherType.ERROR));
            registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 40);
            return registration;
        }

        @Bean
        FilterRegistrationBean<TraceFilter> fixtureServletNameFilter() {
            FilterRegistrationBean<TraceFilter> registration =
                    new FilterRegistrationBean<>(new TraceFilter("servlet-name-filter"));
            registration.setName("fixtureServletNameFilter");
            registration.addServletNames("dispatcherServlet");
            registration.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.FORWARD, DispatcherType.ERROR);
            registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 41);
            return registration;
        }

        @Bean
        FilterRegistrationBean<TerminatingFilter> fixtureTerminatingFilter() {
            FilterRegistrationBean<TerminatingFilter> registration =
                    new FilterRegistrationBean<>(new TerminatingFilter());
            registration.setName("fixtureTerminatingFilter");
            registration.addUrlPatterns("/fixture/blocked/*");
            registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 30);
            return registration;
        }

        @Bean
        FilterRegistrationBean<ConditionalFilter> fixtureConditionalFilter() {
            FilterRegistrationBean<ConditionalFilter> registration =
                    new FilterRegistrationBean<>(new ConditionalFilter());
            registration.setName("fixtureConditionalFilter");
            registration.addUrlPatterns("/fixture/conditional/*");
            registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 30);
            return registration;
        }

        @Bean
        ServletListenerRegistrationBean<FixtureContextListener> fixtureContextListener() {
            return new ServletListenerRegistrationBean<>(new FixtureContextListener());
        }

        @Bean
        ServletListenerRegistrationBean<FixtureRequestListener> fixtureRequestListener() {
            return new ServletListenerRegistrationBean<>(new FixtureRequestListener());
        }

        @Bean
        ServletListenerRegistrationBean<FixtureSessionListener> fixtureSessionListener() {
            return new ServletListenerRegistrationBean<>(new FixtureSessionListener());
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    static class ChildMvcConfiguration {
        @Bean("viewFixtureController")
        ViewFixtureController childViewFixtureController() {
            return new ViewFixtureController();
        }

        @Bean
        InheritedViewFixtureController inheritedViewFixtureController() {
            return new InheritedViewFixtureController();
        }

        @Bean
        DirectErrorController directErrorController() {
            return new DirectErrorController();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    static class InheritedChildMvcConfiguration {
        @Bean
        InheritedViewFixtureController inheritedViewFixtureController() {
            return new InheritedViewFixtureController();
        }
    }

    static final class Counters {
        static final AtomicInteger lazyBeans = new AtomicInteger();
        static final AtomicInteger prototypes = new AtomicInteger();
        static final AtomicInteger prototypeDestructions = new AtomicInteger();
        static final AtomicInteger factoryBeans = new AtomicInteger();
        static final AtomicInteger factoryProducts = new AtomicInteger();
        static final AtomicInteger unknownFactories = new AtomicInteger();
        static final AtomicInteger unknownFactoryProducts = new AtomicInteger();
        static final AtomicInteger handlers = new AtomicInteger();
        static final AtomicInteger terminatingFilterHandlers = new AtomicInteger();
        static final AtomicInteger contextInitialized = new AtomicInteger();
        static final AtomicInteger requestInitialized = new AtomicInteger();
        static final AtomicInteger errorDispatches = new AtomicInteger();
        static final AtomicInteger sessionsCreated = new AtomicInteger();
        static final AtomicInteger sessionsDestroyed = new AtomicInteger();
        static final AtomicInteger unregisteredListenerCallbacks = new AtomicInteger();
        static final AtomicInteger proxyTargetAccesses = new AtomicInteger();
        static final AtomicInteger scopedTargets = new AtomicInteger();
        static final List<String> filterOrder = java.util.Collections.synchronizedList(new ArrayList<>());

        private Counters() {
        }

        static void reset() {
            lazyBeans.set(0);
            prototypes.set(0);
            prototypeDestructions.set(0);
            factoryBeans.set(0);
            factoryProducts.set(0);
            unknownFactories.set(0);
            unknownFactoryProducts.set(0);
            handlers.set(0);
            terminatingFilterHandlers.set(0);
            contextInitialized.set(0);
            requestInitialized.set(0);
            errorDispatches.set(0);
            sessionsCreated.set(0);
            sessionsDestroyed.set(0);
            unregisteredListenerCallbacks.set(0);
            proxyTargetAccesses.set(0);
            scopedTargets.set(0);
            filterOrder.clear();
        }
    }

    static class FixtureDependency {
        private final String name;

        FixtureDependency(String name) {
            this.name = name;
        }

        String name() {
            return name;
        }
    }

    static final class ConstructorConsumer {
        private final FixtureDependency dependency;

        ConstructorConsumer(FixtureDependency dependency) {
            this.dependency = dependency;
        }

        FixtureDependency dependency() {
            return dependency;
        }
    }

    static final class FieldConsumer {
        @org.springframework.beans.factory.annotation.Autowired
        private FixtureDependency fixturePrimary;
        private MissingDependency ignoredUnannotatedField;

        FixtureDependency dependency() {
            return fixturePrimary;
        }
    }

    static final class OptionalFieldConsumer {
        @org.springframework.beans.factory.annotation.Autowired(required = false)
        private FixtureDependency optionalPresent;
        @org.springframework.beans.factory.annotation.Autowired(required = false)
        private MissingDependency optionalMissing;
    }

    static final class SetterConsumer {
        private FixtureDependency dependency;

        @org.springframework.beans.factory.annotation.Autowired
        void setFixtureDependency(FixtureDependency fixturePrimary) {
            dependency = fixturePrimary;
        }

        FixtureDependency dependency() {
            return dependency;
        }
    }

    static final class FactoryConsumer {
        private final FixtureDependency dependency;

        FactoryConsumer(FixtureDependency dependency) {
            this.dependency = dependency;
        }

        FixtureDependency dependency() {
            return dependency;
        }
    }

    static final class AggregateConsumer {
        private final List<FixtureDependency> dependencies;
        private final Optional<MissingDependency> optional;
        private final ObjectProvider<MissingDependency> provider;

        AggregateConsumer(List<FixtureDependency> dependencies, Optional<MissingDependency> optional,
                          ObjectProvider<MissingDependency> provider) {
            this.dependencies = List.copyOf(dependencies);
            this.optional = optional;
            this.provider = provider;
        }

        List<FixtureDependency> dependencies() {
            return dependencies;
        }

        Optional<MissingDependency> optional() {
            return optional;
        }

        ObjectProvider<MissingDependency> provider() {
            return provider;
        }
    }

    static final class AmbiguousDependency {
        private final String name;

        AmbiguousDependency(String name) {
            this.name = name;
        }

        String name() {
            return name;
        }
    }

    static final class AmbiguousConsumer {
        private final Object dependency;

        AmbiguousConsumer(Object dependency) {
            this.dependency = dependency;
        }

        Object dependency() {
            return dependency;
        }
    }

    static final class MissingDependency {
    }

    static final class Foundation {
    }

    static final class Marker {
    }

    static final class DisconnectedBean {
    }

    static final class LazyBean {
        LazyBean() {
            Counters.lazyBeans.incrementAndGet();
        }
    }

    static final class PrototypeBean implements org.springframework.beans.factory.DisposableBean {
        PrototypeBean() {
            Counters.prototypes.incrementAndGet();
        }

        @Override
        public void destroy() {
            Counters.prototypeDestructions.incrementAndGet();
        }
    }

    static final class CountingFactoryBean implements org.springframework.beans.factory.FactoryBean<FactoryProduct> {
        CountingFactoryBean() {
            Counters.factoryBeans.incrementAndGet();
        }

        @Override
        public FactoryProduct getObject() {
            Counters.factoryProducts.incrementAndGet();
            return new FactoryProduct();
        }

        @Override
        public Class<?> getObjectType() {
            return FactoryProduct.class;
        }
    }

    static final class FactoryProduct {
    }

    static final class UnknownFactoryBean implements org.springframework.beans.factory.FactoryBean<Object> {
        UnknownFactoryBean() {
            Counters.unknownFactories.incrementAndGet();
        }

        @Override
        public Object getObject() {
            Counters.unknownFactoryProducts.incrementAndGet();
            return new Object();
        }

        @Override
        public Class<?> getObjectType() {
            return null;
        }
    }

    interface ProxyContract {
        String marker();
    }

    static class ProxyTarget implements ProxyContract {
        @Override
        public String marker() {
            return "proxy";
        }
    }

    static class ScopedBean {
        private final String scope;

        ScopedBean(String scope) {
            Counters.scopedTargets.incrementAndGet();
            this.scope = scope;
        }

        String scope() {
            return scope;
        }
    }

    static final class ExplicitScopeBean {
    }

    static class ScopedAttribute {
        private final String attributeName;
        private final String scopeName;

        ScopedAttribute(String attributeName, String scopeName) {
            Counters.scopedTargets.incrementAndGet();
            this.attributeName = attributeName;
            this.scopeName = scopeName;
        }

        String attributeName() {
            return attributeName;
        }

        String scopeName() {
            return scopeName;
        }
    }

    static final class LifecycleBean {
        static final AtomicInteger initialized = new AtomicInteger();
        static final AtomicInteger destroyed = new AtomicInteger();

        void initialize() {
            initialized.incrementAndGet();
        }

        void destroy() {
            destroyed.incrementAndGet();
        }
    }

    static final class LifecycleMetadataBean implements org.springframework.beans.factory.InitializingBean,
            org.springframework.beans.factory.DisposableBean {
        static final AtomicInteger constructions = new AtomicInteger();
        static final AtomicInteger initialized = new AtomicInteger();
        static final AtomicInteger destroyed = new AtomicInteger();

        LifecycleMetadataBean() {
            constructions.incrementAndGet();
        }

        @jakarta.annotation.PostConstruct
        void postConstruct() {
            initialized.incrementAndGet();
        }

        @jakarta.annotation.PreDestroy
        void preDestroy() {
            destroyed.incrementAndGet();
        }

        @Override
        public void afterPropertiesSet() {
            initialized.incrementAndGet();
        }

        @Override
        public void destroy() {
            destroyed.incrementAndGet();
        }
    }

    static final class InferredCloseBean implements AutoCloseable {
        static final AtomicInteger constructions = new AtomicInteger();

        InferredCloseBean() {
            constructions.incrementAndGet();
        }

        @Override
        public void close() {
        }
    }

    static final class SessionLifecycleBean {
        static final AtomicInteger constructions = new AtomicInteger();

        SessionLifecycleBean() {
            constructions.incrementAndGet();
        }

        void destroy() {
        }
    }

    static class FixtureServlet extends HttpServlet {
        @Override
        protected void doGet(jakarta.servlet.http.HttpServletRequest request,
                             jakarta.servlet.http.HttpServletResponse response) throws IOException {
            response.setContentType("text/plain;charset=UTF-8");
            response.getWriter().write("fixture-servlet");
        }
    }

    static final class TraceFilter implements Filter {
        private final String label;

        TraceFilter(String label) {
            this.label = label;
        }

        @Override
        public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            Counters.filterOrder.add(label);
            if (request.getDispatcherType() == DispatcherType.ERROR) {
                Counters.errorDispatches.incrementAndGet();
            }
            chain.doFilter(request, response);
        }
    }

    static final class TerminatingFilter implements Filter {
        @Override
        public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            ((jakarta.servlet.http.HttpServletResponse) response).sendError(403);
        }
    }

    static final class ConditionalFilter implements Filter {
        @Override
        public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            String proceed = ((jakarta.servlet.http.HttpServletRequest) request).getHeader("X-Fixture-Continue");
            if ("yes".equals(proceed)) {
                chain.doFilter(request, response);
            } else {
                ((jakarta.servlet.http.HttpServletResponse) response).sendError(403);
            }
        }
    }

    static final class FixtureContextListener implements jakarta.servlet.ServletContextListener {
        @Override
        public void contextInitialized(jakarta.servlet.ServletContextEvent event) {
            Counters.contextInitialized.incrementAndGet();
        }
    }

    static final class FixtureRequestListener implements jakarta.servlet.ServletRequestListener {
        @Override
        public void requestInitialized(jakarta.servlet.ServletRequestEvent event) {
            Counters.requestInitialized.incrementAndGet();
        }
    }

    static final class FixtureSessionListener implements jakarta.servlet.http.HttpSessionListener {
        @Override
        public void sessionCreated(jakarta.servlet.http.HttpSessionEvent event) {
            Counters.sessionsCreated.incrementAndGet();
        }

        @Override
        public void sessionDestroyed(jakarta.servlet.http.HttpSessionEvent event) {
            Counters.sessionsDestroyed.incrementAndGet();
        }
    }

    static final class UnregisteredFixtureListener implements jakarta.servlet.ServletContextListener {
        @Override
        public void contextInitialized(jakarta.servlet.ServletContextEvent event) {
            Counters.unregisteredListenerCallbacks.incrementAndGet();
        }
    }

    static final class WebApiUsageFixture {
        void attributes(ServletRequest request, HttpSession session, ServletContext context,
                        String dynamicName, Object value) {
            request.getAttribute("fixture.shared");
            request.setAttribute("fixture.shared", "never-export-me");
            request.removeAttribute("fixture.shared");
            request.getAttribute(dynamicName);
            session.getAttribute("fixture.shared");
            session.setAttribute("fixture.shared", value);
            session.removeAttribute("fixture.shared");
            context.getAttribute("fixture.shared");
            context.setAttribute("fixture.shared", value);
            context.removeAttribute("fixture.shared");
        }

        void sessions(HttpServletRequest request) {
            request.getSession();
            request.getSession(true);
            request.getSession(false);
        }

        void dispatch(HttpServletRequest request, HttpServletResponse response, String dynamicPath,
                      boolean chooseLiteral) throws IOException, ServletException {
            request.getRequestDispatcher("/fixture/dispatch/target").forward(request, response);
            request.getRequestDispatcher("/fixture/dispatch/include").include(request, response);
            request.getRequestDispatcher(dynamicPath).forward(request, response);
            RequestDispatcher dispatcher;
            if (chooseLiteral) {
                dispatcher = request.getRequestDispatcher("/fixture/branch/literal");
            } else {
                dispatcher = request.getRequestDispatcher(dynamicPath);
            }
            dispatcher.forward(request, response);
            response.sendRedirect("/fixture/method");
            response.sendError(409);
        }

        void unrelatedCall(String name, Object value) {
            new UnrelatedAttributeOwner().setAttribute(name, value);
        }
    }

    static final class UnrelatedAttributeOwner {
        void setAttribute(String name, Object value) {
        }

        void addAttribute(String name, Object value) {
        }
    }

    interface FixtureMapper {
        String marker();
    }

    interface FixtureRepository {
        String marker();
    }

    static final class FixtureService {
        String marker() {
            return "service";
        }
    }

    @RestController
    @RequestMapping("/fixture")
    static final class FrameworkFixtureController {
        private final FixtureService service;
        private final FixtureMapper mapper;
        private final FixtureRepository repository;
        private final ScopedBean requestScoped;
        private final ScopedAttribute requestAttribute;
        private final ScopedAttribute sessionAttribute;

        FrameworkFixtureController(FixtureService service, FixtureMapper mapper, FixtureRepository repository,
                                   ScopedBean requestScoped, ScopedAttribute requestAttribute,
                                   ScopedAttribute sessionAttribute) {
            this.service = service;
            this.mapper = mapper;
            this.repository = repository;
            this.requestScoped = requestScoped;
            this.requestAttribute = requestAttribute;
            this.sessionAttribute = sessionAttribute;
        }

        @GetMapping("/method")
        String getMethod() {
            return "GET";
        }

        @PostMapping("/method")
        String postMethod() {
            return "POST";
        }

        @GetMapping({"/multi", "/multi-alias"})
        String multipleMappings() {
            return "multi";
        }

        @GetMapping(value = "/condition", params = "mode=one", headers = "X-Fixture=on",
                produces = "text/plain")
        String firstCondition() {
            return "condition-one";
        }

        @GetMapping(value = "/condition", params = "mode=two", headers = "X-Fixture=on",
                produces = "text/plain")
        String secondCondition() {
            return "condition-two";
        }

        @PostMapping(value = "/condition", params = "mode=post", headers = "X-Fixture=on",
                consumes = "text/plain", produces = "application/json")
        Map<String, String> postCondition() {
            return Map.of("condition", "post");
        }

        @GetMapping(value = "/overload", params = "!detail")
        String overloaded() {
            return "overload-base";
        }

        @GetMapping(value = "/overload", params = "detail")
        String overloaded(@RequestParam("detail") String detail) {
            return "overload-" + detail;
        }

        @GetMapping("/direct")
        String directDependencies() {
            return service.marker() + ":" + mapper.marker() + ":" + repository.marker();
        }

        @GetMapping("/rest")
        org.springframework.http.ResponseEntity<Map<String, String>> rest() {
            return org.springframework.http.ResponseEntity.ok(Map.of("category", "fixture", "result", "ready"));
        }

        @GetMapping("/http-entity")
        org.springframework.http.HttpEntity<String> httpEntity() {
            return new org.springframework.http.HttpEntity<>("safe");
        }

        @GetMapping("/redirect")
        org.springframework.http.ResponseEntity<Void> redirect(jakarta.servlet.http.HttpServletRequest request) {
            return org.springframework.http.ResponseEntity.status(302)
                    .header("Location", request.getContextPath() + "/fixture/method").build();
        }

        @PostMapping("/binding/{id}")
        org.springframework.http.ResponseEntity<FixtureForm> binding(
                @PathVariable("id") Long id,
                @RequestParam("mode") String mode,
                @RequestBody FixtureForm body,
                @ModelAttribute("form") FixtureForm form) {
            return org.springframework.http.ResponseEntity.ok(body);
        }

        @GetMapping("/dispatch/redirect")
        void redirectUsingServlet(jakarta.servlet.http.HttpServletResponse response) throws IOException {
            response.sendRedirect("/fixture/dispatch/target");
        }

        @GetMapping("/dispatch/context-redirect")
        void redirectUsingContextPath(jakarta.servlet.http.HttpServletResponse response) throws IOException {
            response.sendRedirect("/fixture-app/fixture/dispatch/target");
        }

        @GetMapping("/dispatch/external-redirect")
        void redirectExternal(jakarta.servlet.http.HttpServletResponse response) throws IOException {
            response.sendRedirect("https://external.example.test/target");
        }

        @GetMapping("/failure")
        void failure(jakarta.servlet.http.HttpServletResponse response) throws IOException {
            response.sendError(500);
        }

        @GetMapping("/error")
        String directErrorMapping() {
            return "direct-error";
        }

        @GetMapping("/scope/request")
        String requestScope() {
            return requestScoped.scope();
        }

        @GetMapping("/scope/attributes")
        String sameAttributeInDistinctScopes(jakarta.servlet.http.HttpServletRequest request) {
            String result = requestAttribute.attributeName() + ":" + requestAttribute.scopeName() + ":"
                    + sessionAttribute.attributeName() + ":" + sessionAttribute.scopeName();
            request.getSession(true).invalidate();
            return result;
        }

        @GetMapping("/blocked/target")
        String blockedTarget() {
            Counters.terminatingFilterHandlers.incrementAndGet();
            return "handler-reached";
        }

        @GetMapping("/conditional/target")
        String conditionalTarget() {
            Counters.handlers.incrementAndGet();
            return "conditional-reached";
        }

        @GetMapping("/session")
        String session(jakarta.servlet.http.HttpServletRequest request) {
            request.getSession(true).setAttribute("fixture-marker", "safe");
            return "session-created";
        }

        @GetMapping("/session/invalidate")
        String invalidateSession(jakarta.servlet.http.HttpServletRequest request) {
            request.getSession(true).invalidate();
            return "session-invalidated";
        }

        @GetMapping("/parameters")
        String parameters(@RequestParam("value") String value, jakarta.servlet.http.HttpServletRequest request,
                          jakarta.servlet.http.HttpServletResponse response) {
            response.setHeader("X-Fixture-Request", request.getRequestURI());
            return value;
        }

        @RequestMapping(value = "/dispatch/forward", method = RequestMethod.GET)
        void forward(jakarta.servlet.http.HttpServletRequest request,
                     jakarta.servlet.http.HttpServletResponse response) throws Exception {
            request.setAttribute("fixture.marker", "forwarded");
            request.getRequestDispatcher("/fixture/dispatch/target").forward(request, response);
        }

        @RequestMapping("/dispatch/any-forward")
        void anyMethodForward(jakarta.servlet.http.HttpServletRequest request,
                              jakarta.servlet.http.HttpServletResponse response) throws Exception {
            request.setAttribute("fixture.marker", "any-forward");
            request.getRequestDispatcher("/fixture/dispatch/target").forward(request, response);
        }

        @RequestMapping(value = "/dispatch/include", method = RequestMethod.GET)
        void include(jakarta.servlet.http.HttpServletRequest request,
                     jakarta.servlet.http.HttpServletResponse response) throws Exception {
            request.setAttribute("fixture.marker", "included");
            request.getRequestDispatcher("/fixture/dispatch/target").include(request, response);
        }

        @RequestMapping(value = "/dispatch/dynamic", method = RequestMethod.GET)
        void dynamicDispatch(@RequestParam("path") String path, jakarta.servlet.http.HttpServletRequest request,
                             jakarta.servlet.http.HttpServletResponse response) throws Exception {
            request.setAttribute("fixture.marker", "dynamic");
            request.getRequestDispatcher(path).forward(request, response);
        }

        @GetMapping("/dispatch/conditional-forward")
        void forwardToConditionalTarget(jakarta.servlet.http.HttpServletRequest request,
                                        jakarta.servlet.http.HttpServletResponse response) throws Exception {
            request.getRequestDispatcher("/fixture/dispatch/conditional-target").forward(request, response);
        }

        @GetMapping(value = "/dispatch/conditional-target", params = "mode=one")
        String conditionalDispatchTarget() {
            return "conditional-target";
        }

        @GetMapping("/dispatch/target")
        String dispatchTarget(jakarta.servlet.http.HttpServletRequest request) {
            return String.valueOf(request.getAttribute("fixture.marker"));
        }
    }

    @RestController
    static final class PlainFixtureController {
        @GetMapping("/fixture/plain")
        String plain() {
            return "plain";
        }
    }

    record FixtureForm(String value) {
    }

    @Controller
    static final class ViewFixtureController {
        @GetMapping("/fixture/view")
        String literalView(Model model) {
            model.addAttribute("fixtureLiteral", "safe");
            new UnrelatedAttributeOwner().addAttribute("notModel", "safe");
            return "fixture";
        }

        @GetMapping("/fixture/model-and-view")
        ModelAndView modelAndView() {
            ModelAndView result = new ModelAndView("fixture-detail");
            result.addObject("detailMarker", "safe");
            return result;
        }

        @GetMapping("/fixture/dynamic-view")
        String dynamicView(@RequestParam("view") String view, Model model) {
            model.addAttribute(view, "safe");
            return view;
        }

        @GetMapping("/fixture/dynamic-model-view-attribute")
        ModelAndView dynamicModelViewAttribute(@RequestParam("name") String name) {
            ModelAndView result = new ModelAndView("fixture-detail");
            result.addObject(name, "safe");
            return result;
        }

        @GetMapping("/fixture/model-map")
        Map<String, String> modelMap() {
            return Map.of("fixtureModel", "safe");
        }

        @GetMapping("/model-return")
        Model modelReturn() {
            return new org.springframework.ui.ExtendedModelMap();
        }

        @GetMapping("/fixture/model-map-attribute")
        String modelMapAttribute(org.springframework.ui.ModelMap model) {
            model.addAttribute("mapLiteral", "do-not-export-model-value-c5");
            return "fixture";
        }

        @GetMapping("/fixture/conditional-view")
        String conditionalView(@RequestParam("mode") String mode) {
            if ("one".equals(mode)) return "fixture";
            return "fixture-detail";
        }

        @GetMapping("/fixture/redirect-view")
        String redirectView() {
            return "redirect:/fixture/view";
        }

        @GetMapping("/fixture/relative-redirect-view")
        String relativeRedirectView() {
            return "redirect:relative-target";
        }

        @GetMapping("/fixture/forward-view")
        String forwardView() {
            return "forward:/fixture/view";
        }

        @GetMapping("/fixture/view-object")
        org.springframework.web.servlet.View viewObject() {
            return null;
        }

        ModelAndView literalAttributeAndView(String name, String value) {
            ModelAndView result = new ModelAndView("fixture-detail");
            result.addObject("literalName", value);
            result.addObject(name, value);
            return result;
        }
    }

    @Controller
    static final class InheritedViewFixtureController extends BaseInheritedViewFixtureController
            implements DefaultViewFixtureContract, GenericBridgeViewFixtureContract<String> {
        @Override
        public String bridgeView(Model model) {
            model.addAttribute("bridgeModelName", "safe");
            return "bridge-fixture";
        }
    }

    static class BaseInheritedViewFixtureController {
        @GetMapping("/fixture/inherited-view")
        String inheritedView(Model model) {
            model.addAttribute("inheritedModelName", "safe");
            return "inherited-fixture";
        }
    }

    interface DefaultViewFixtureContract {
        @GetMapping("/fixture/default-view")
        default String defaultView(Model model) {
            model.addAttribute("defaultModelName", "safe");
            return "default-fixture";
        }
    }

    interface GenericBridgeViewFixtureContract<T> {
        @GetMapping("/fixture/bridge-view")
        T bridgeView(Model model);
    }

    @Controller
    static final class DirectErrorController {
        @GetMapping("/error")
        String directErrorMapping() {
            return "direct-error-route";
        }
    }
}
