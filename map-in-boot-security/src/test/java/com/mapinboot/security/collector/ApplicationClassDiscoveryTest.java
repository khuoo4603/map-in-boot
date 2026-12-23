package com.mapinboot.security.collector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.mapinboot.core.collection.model.CollectionContext;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

class ApplicationClassDiscoveryTest {

    @Test
    void distinguishesSdkAndExternalClassOriginsWithoutPackageRules() throws Exception {
        Class<?> starterHandler = Class.forName(
                "com.mapinboot.starter.web.ui.MapInBootUiController", false,
                Thread.currentThread().getContextClassLoader());

        assertTrue(ApplicationClassDiscovery.isSdkOwnedClass(ApplicationClassDiscovery.class));
        assertTrue(ApplicationClassDiscovery.isSdkOwnedClass(starterHandler));
        assertFalse(ApplicationClassDiscovery.isSdkOwnedClass(HandlerFixture.class));
        assertTrue(ApplicationClassDiscovery.isExternalHandlerClass(RequestMappingHandlerMapping.class));
        assertFalse(ApplicationClassDiscovery.isExternalHandlerClass(HandlerFixture.class));
    }

    @Test
    void discoversRegisteredBeansAndHandlersWithinDerivedPackages() {
        try (AnnotationConfigApplicationContext context = context(FixtureConfiguration.class)) {
            ApplicationClassDiscovery.Discovery discovery = ApplicationClassDiscovery.discover(
                    context, "execution-one", "security-class-discovery-test", "후보");
            Set<String> classNames = discovery.targetClasses().stream()
                    .map(Class::getName)
                    .collect(Collectors.toSet());

            assertTrue(classNames.contains(HandlerFixture.class.getName()));
            assertTrue(classNames.contains(RegisteredService.class.getName()));
            assertTrue(classNames.contains(RegisteredContract.class.getName()));
            assertFalse(classNames.contains(UnregisteredPlainFixture.class.getName()));
            assertFalse(classNames.contains(UnregisteredComponent.class.getName()));
            assertTrue(discovery.metrics().acceptedPackages().contains("com.mapinboot.security.collector"));
            assertTrue(discovery.metrics().beanStartPoints() > 0);
            assertTrue(discovery.metrics().handlerStartPoints() > 0);
            assertTrue(discovery.metrics().metadataClassCount()
                    >= discovery.metrics().metadataCandidateCount());
            assertTrue(discovery.metrics().metadataCandidateCount() > 0);
            assertTrue(discovery.metrics().loadedCandidateCount() > 0);
            assertTrue(discovery.metrics().scanDurationMillis() >= 0);
        }
    }

    @Test
    void reusesClassGraphOutputOnlyWithinTheSameCollectionExecution() {
        try (AnnotationConfigApplicationContext context = context(FixtureConfiguration.class)) {
            ApplicationClassDiscovery.Discovery first = ApplicationClassDiscovery.discover(
                    context, "execution-one", "security-first", "첫 수집");
            ApplicationClassDiscovery.Discovery reused = ApplicationClassDiscovery.discover(
                    context, "execution-one", "security-second", "둘째 수집");
            ApplicationClassDiscovery.Discovery nextExecution = ApplicationClassDiscovery.discover(
                    context, "execution-two", "security-third", "다음 수집");

            assertEquals(first.targetClasses(), reused.targetClasses());
            assertEquals(first.candidateClassNames(), reused.candidateClassNames());
            assertEquals(0, reused.metrics().scanDurationMillis());
            assertEquals(first.targetClasses(), nextExecution.targetClasses());
            assertTrue(nextExecution.metrics().scanDurationMillis() >= 0);

            AtomicInteger scanCalls = new AtomicInteger();
            Object executionScope = new String("cache-execution-one");
            var cached = ApplicationClassDiscovery.cachedScan(
                    context, executionScope, "asm:class-key", scanCalls::incrementAndGet);
            var cacheHit = ApplicationClassDiscovery.cachedScan(
                    context, executionScope, "asm:class-key", scanCalls::incrementAndGet);
            var distinctScope = ApplicationClassDiscovery.cachedScan(
                    context, new String("cache-execution-one"), "asm:class-key", scanCalls::incrementAndGet);
            var recomputed = ApplicationClassDiscovery.cachedScan(
                    context, new Object(), "asm:class-key", scanCalls::incrementAndGet);

            assertEquals(1, cached.value());
            assertFalse(cached.hit());
            assertEquals(1, cacheHit.value());
            assertTrue(cacheHit.hit());
            assertEquals(2, distinctScope.value());
            assertFalse(distinctScope.hit());
            assertEquals(3, recomputed.value());
            assertFalse(recomputed.hit());
            assertEquals(3, scanCalls.get());
        }
    }

    @Test
    void cachedDiscoveryAndAsmOutputsMatchUncachedExecution() {
        try (AnnotationConfigApplicationContext cachedContext = context(FixtureConfiguration.class);
             AnnotationConfigApplicationContext uncachedContext = new AnnotationConfigApplicationContext()) {
            uncachedContext.register(FixtureConfiguration.class);
            uncachedContext.refresh();
            Object executionScope = new Object();

            ApplicationClassDiscovery.Discovery cached = ApplicationClassDiscovery.discover(
                    cachedContext, executionScope, "same-adapter", "fixture");
            ApplicationClassDiscovery.Discovery reused = ApplicationClassDiscovery.discover(
                    cachedContext, executionScope, "same-adapter", "fixture");
            ApplicationClassDiscovery.Discovery uncached = ApplicationClassDiscovery.discover(
                    uncachedContext, new Object(), "same-adapter", "fixture");

            assertEquals(uncached.targetClasses(), cached.targetClasses());
            assertEquals(uncached.candidateClassNames(), cached.candidateClassNames());
            assertEquals(uncached.diagnostics(), cached.diagnostics());
            assertEquals(uncached.partial(), cached.partial());
            assertEquals(cached.targetClasses(), reused.targetClasses());
            assertEquals(cached.candidateClassNames(), reused.candidateClassNames());
            assertEquals(cached.diagnostics(), reused.diagnostics());

            BytecodeUsageScanner.ScanResult expected = BytecodeUsageScanner.scan(HandlerFixture.class);
            BytecodeUsageScanner.ScanResult first = BytecodeUsageScanner.scan(
                    HandlerFixture.class, cachedContext, executionScope);
            BytecodeUsageScanner.ScanResult second = BytecodeUsageScanner.scan(
                    HandlerFixture.class, cachedContext, executionScope);

            assertEquals(expected, first);
            assertEquals(first, second);
        }
    }

    @Test
    void childContextDoesNotReuseParentDiscoveryCache() {
        try (AnnotationConfigApplicationContext parent = context(FixtureConfiguration.class)) {
            AnnotationConfigApplicationContext child = new AnnotationConfigApplicationContext();
            child.setParent(parent);
            child.refresh();
            AtomicInteger scanCalls = new AtomicInteger();
            try {
                ApplicationClassDiscovery.cachedScan(
                        child, "child-execution", "classgraph:child-key", scanCalls::incrementAndGet);
                ApplicationClassDiscovery.cachedScan(
                        child, "child-execution", "classgraph:child-key", scanCalls::incrementAndGet);

                assertEquals(2, scanCalls.get());
                assertTrue(parent.containsLocalBean("mapInBootDiscoveryScanCache"));
                assertFalse(child.containsLocalBean("mapInBootDiscoveryScanCache"));
            } finally {
                child.close();
            }
        }
    }

    @Test
    void inspectsLazyBeanMetadataWithoutCreatingTheBean() {
        LazyFixture.created = false;
        try (AnnotationConfigApplicationContext context = context(LazyConfiguration.class)) {
            ApplicationClassDiscovery.Discovery discovery = ApplicationClassDiscovery.discover(
                    context, "execution-proxy", "security-class-discovery-test", "후보");

            assertTrue(discovery.targetClasses().stream()
                    .anyMatch(type -> type.getName().equals(LazyFixture.class.getName())));
            assertFalse(LazyFixture.created);
            assertTrue(discovery.diagnostics().isEmpty());
        }
    }

    @Test
    void excludesGeneratedJdkProxyBytecodeWhileRetainingItsInterface() {
        try (AnnotationConfigApplicationContext context = context(JdkProxyConfiguration.class)) {
            Class<?> proxyClass = context.getBean(ProxyContract.class).getClass();
            assertTrue(Proxy.isProxyClass(proxyClass));
            assertNotNull(BytecodeUsageScanner.scan(proxyClass).diagnostic());

            ApplicationClassDiscovery.Discovery discovery = ApplicationClassDiscovery.discover(
                    context, "execution-aop", "security-class-discovery-test", "후보");

            assertFalse(discovery.targetClasses().contains(proxyClass));
            assertFalse(discovery.candidateClassNames().contains(proxyClass.getName()),
                    discovery.candidateClassNames().stream().filter(name -> name.contains("$Proxy")).toList().toString());
            List<String> affectedAdapters = new ArrayList<>();
            for (var adapter : List.of(
                    new JwtUsageCollectorAdapter(),
                    new SessionUsageCollectorAdapter(),
                    new HeaderUsageCollectorAdapter(),
                    new PrincipalUsageCollectorAdapter())) {
                var result = adapter.collect(new CollectionContext(context, "main", "instance"));
                result.diagnostics().stream()
                        .filter(diagnostic -> diagnostic.summary().contains(proxyClass.getName()))
                        .forEach(diagnostic -> affectedAdapters.add(
                                adapter.getClass().getSimpleName() + ": " + diagnostic.summary()));
            }
            assertTrue(affectedAdapters.isEmpty(), affectedAdapters.toString());
            assertTrue(discovery.targetClasses().contains(ProxyContract.class));
        }
    }

    @Test
    void resolvesSpringAopJdkAndCglibTargets() {
        try (AnnotationConfigApplicationContext context = context(AopProxyConfiguration.class)) {
            ApplicationClassDiscovery.Discovery discovery = ApplicationClassDiscovery.discover(
                    context, "execution-lazy", "security-class-discovery-test", "후보");
            Set<String> classNames = discovery.targetClasses().stream()
                    .map(Class::getName)
                    .collect(Collectors.toSet());

            assertTrue(classNames.contains(JdkAopTarget.class.getName()));
            assertTrue(classNames.contains(CglibAopTarget.class.getName()));
            assertFalse(discovery.targetClasses().stream().anyMatch(Proxy::isProxyClass));
            assertFalse(classNames.stream().anyMatch(name -> name.contains("$$SpringCGLIB$$")));
            assertTrue(discovery.diagnostics().isEmpty());
        }
    }

    private AnnotationConfigApplicationContext context(Class<?> configuration) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getBeanFactory().registerSingleton("mapInBootDiscoveryScanCache", new HashMap<String, Object>());
        context.register(configuration);
        context.refresh();
        return context;
    }

    interface RegisteredContract {
    }

    interface ProxyContract {
        String principalName();
    }

    interface AopContract {
        String value();
    }

    static class JdkAopTarget implements AopContract {
        @Override
        public String value() {
            return "value";
        }
    }

    static class CglibAopTarget {
        public String value() {
            return "value";
        }
    }

    @Service
    static class RegisteredService implements RegisteredContract {
    }

    @RestController
    static class HandlerFixture {

        public void handle() {
        }
    }

    static class UnregisteredPlainFixture {
    }

    @Service
    static class UnregisteredComponent {
    }

    static class LazyFixture {
        private static boolean created;

        LazyFixture() {
            created = true;
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class JdkProxyConfiguration {

        @Bean
        ProxyContract jdkProxy() {
            return (ProxyContract) Proxy.newProxyInstance(
                    ProxyContract.class.getClassLoader(), new Class<?>[]{ProxyContract.class},
                    (proxy, method, arguments) -> null);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class AopProxyConfiguration {

        @Bean
        AopContract jdkAopBean() {
            ProxyFactory factory = new ProxyFactory(new JdkAopTarget());
            factory.setInterfaces(AopContract.class);
            return (AopContract) factory.getProxy();
        }

        @Bean
        CglibAopTarget cglibAopBean() {
            ProxyFactory factory = new ProxyFactory(new CglibAopTarget());
            factory.setProxyTargetClass(true);
            return (CglibAopTarget) factory.getProxy();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class FixtureConfiguration {

        @Bean
        HandlerFixture handlerFixture() {
            return new HandlerFixture();
        }

        @Bean
        RegisteredService registeredService() {
            return new RegisteredService();
        }

        @Bean
        RequestMappingHandlerMapping requestMappingHandlerMapping(HandlerFixture handlerFixture)
                throws NoSuchMethodException {
            RequestMappingHandlerMapping mapping = new RequestMappingHandlerMapping();
            Method handler = HandlerFixture.class.getDeclaredMethod("handle");
            mapping.registerMapping(
                    RequestMappingInfo.paths("/fixture").methods(RequestMethod.GET).build(), handlerFixture, handler);
            return mapping;
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class LazyConfiguration {

        @Bean
        @Lazy
        LazyFixture lazyFixture() {
            return new LazyFixture();
        }
    }
}
