package com.mapinboot.starter.autoconfigure;

import com.mapinboot.core.analysis.AnalysisAdapter;
import com.mapinboot.core.analysis.AnalysisProvider;
import com.mapinboot.core.collection.CollectionProvider;
import com.mapinboot.core.collection.CollectorAdapter;
import com.mapinboot.core.common.SdkLoggingPolicy;
import com.mapinboot.core.finding.FindingEvaluator;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureAssembler;
import com.mapinboot.starter.bootstrap.MapInBootBootstrap;
import com.mapinboot.starter.analyzer.BeanDependencyAnalysisAdapter;
import com.mapinboot.starter.analyzer.MvcBoundaryAnalysisAdapter;
import com.mapinboot.starter.analyzer.ScopeLifecycleAnalysisAdapter;
import com.mapinboot.starter.analyzer.ServletStructureAnalysisAdapter;
import com.mapinboot.starter.collector.BeanRegistrationCollectorAdapter;
import com.mapinboot.starter.collector.EndpointMappingCollectorAdapter;
import com.mapinboot.starter.collector.HostRuntimeArchitectureCollector;
import com.mapinboot.starter.collector.MvcRuntimeArchitectureCollector;
import com.mapinboot.starter.collector.ServletRuntimeArchitectureCollector;
import com.mapinboot.starter.collector.ServletFilterCollectorAdapter;
import com.mapinboot.starter.collector.ServletRegistrationCollectorAdapter;
import com.mapinboot.starter.collector.ServletListenerCollectorAdapter;
import com.mapinboot.starter.snapshot.LocalSnapshotStore;
import com.mapinboot.starter.snapshot.SnapshotAssembler;
import com.mapinboot.starter.snapshot.SnapshotJsonCodec;
import com.mapinboot.starter.web.api.SnapshotController;
import com.mapinboot.starter.web.api.StatusController;
import com.mapinboot.starter.web.access.WebAccessInterceptor;
import com.mapinboot.starter.web.auth.LoginAttemptLimiter;
import com.mapinboot.starter.web.auth.LoginController;
import com.mapinboot.starter.web.auth.SdkLoginService;
import com.mapinboot.starter.web.MapInBootWebPaths;
import com.mapinboot.starter.web.ui.DevelopmentDiagnosticController;
import com.mapinboot.starter.web.ui.MapInBootUiController;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ExecutorService;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

// Starter Runtime 자동 구성
@AutoConfiguration
@EnableConfigurationProperties(MapInBootProperties.class)
public class MapInBootAutoConfiguration {

    // SDK 실행 자원 조건부 구성
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
    static class RuntimeConfiguration {

        @Bean
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
        @ConditionalOnClass(name = "jakarta.servlet.ServletContext")
        @ConditionalOnMissingBean(ServletRegistrationCollectorAdapter.class)
        ServletRegistrationCollectorAdapter servletRegistrationCollectorAdapter() {
            return new ServletRegistrationCollectorAdapter();
        }

        @Bean
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
        @ConditionalOnClass(name = "jakarta.servlet.ServletContext")
        @ConditionalOnMissingBean(ServletFilterCollectorAdapter.class)
        ServletFilterCollectorAdapter servletFilterCollectorAdapter() {
            return new ServletFilterCollectorAdapter();
        }

        @Bean
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
        @ConditionalOnClass(name = "jakarta.servlet.ServletContext")
        @ConditionalOnMissingBean(ServletListenerCollectorAdapter.class)
        ServletListenerCollectorAdapter servletListenerCollectorAdapter() {
            return new ServletListenerCollectorAdapter();
        }

        @Bean
        @ConditionalOnMissingBean
        CollectionProvider collectionProvider(Environment environment) {
            return new CollectionProvider(SdkLoggingPolicy.isDetailedDebugEnabled(environment));
        }

        @Bean
        @ConditionalOnMissingBean
        AnalysisProvider analysisProvider(Environment environment) {
            return new AnalysisProvider(SdkLoggingPolicy.isDetailedDebugEnabled(environment));
        }

        @Bean
        @ConditionalOnMissingBean
        RuntimeArchitectureAssembler runtimeArchitectureAssembler() {
            return new RuntimeArchitectureAssembler();
        }

        @Bean
        @ConditionalOnMissingBean(BeanRegistrationCollectorAdapter.class)
        BeanRegistrationCollectorAdapter beanRegistrationCollectorAdapter() {
            return new BeanRegistrationCollectorAdapter();
        }

        @Bean
        @ConditionalOnMissingBean(BeanDependencyAnalysisAdapter.class)
        BeanDependencyAnalysisAdapter beanDependencyAnalysisAdapter() {
            return new BeanDependencyAnalysisAdapter();
        }

        @Bean
        @ConditionalOnMissingBean(ServletStructureAnalysisAdapter.class)
        ServletStructureAnalysisAdapter servletStructureAnalysisAdapter() {
            return new ServletStructureAnalysisAdapter();
        }

        @Bean
        @ConditionalOnMissingBean(ScopeLifecycleAnalysisAdapter.class)
        ScopeLifecycleAnalysisAdapter scopeLifecycleAnalysisAdapter() {
            return new ScopeLifecycleAnalysisAdapter();
        }

        @Bean
        @ConditionalOnMissingBean(HostRuntimeArchitectureCollector.class)
        HostRuntimeArchitectureCollector hostRuntimeArchitectureCollector(ApplicationContext applicationContext) {
            return new HostRuntimeArchitectureCollector(applicationContext);
        }

        @Bean
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
        @ConditionalOnClass(name = "jakarta.servlet.ServletContext")
        @ConditionalOnMissingBean(ServletRuntimeArchitectureCollector.class)
        ServletRuntimeArchitectureCollector servletRuntimeArchitectureCollector(ApplicationContext applicationContext) {
            return new ServletRuntimeArchitectureCollector(applicationContext);
        }

        @Bean
        @ConditionalOnMissingBean
        SnapshotAssembler snapshotAssembler(List<FindingEvaluator> findingEvaluators, Environment environment) {
            return new SnapshotAssembler(
                    findingEvaluators, SdkLoggingPolicy.isDetailedDebugEnabled(environment));
        }

        @Bean
        @ConditionalOnMissingBean
        SnapshotJsonCodec snapshotJsonCodec() {
            return new SnapshotJsonCodec();
        }

        @Bean
        @ConditionalOnMissingBean
        LocalSnapshotStore localSnapshotStore(
                MapInBootProperties properties, SnapshotJsonCodec snapshotJsonCodec, Environment environment) {
            return new LocalSnapshotStore(
                    resolveSnapshotDirectory(properties.getSnapshot(), Path.of(".")),
                    properties.getSnapshot().getRetentionDays(),
                    snapshotJsonCodec,
                    SdkLoggingPolicy.isDetailedDebugEnabled(environment));
        }

        @Bean(name = "mapInBootExecutor", destroyMethod = "shutdown", defaultCandidate = false)
        @ConditionalOnMissingBean(name = "mapInBootExecutor")
        ExecutorService mapInBootExecutor() {
            return new MapInBootExecutor();
        }

        @Bean
        @ConditionalOnMissingBean
        MapInBootBootstrap mapInBootBootstrap(
                ApplicationContext applicationContext,
                CollectionProvider collectionProvider,
                AnalysisProvider analysisProvider,
                List<CollectorAdapter> collectorAdapters,
                List<AnalysisAdapter> analysisAdapters,
                @Qualifier("mapInBootExecutor") ExecutorService executor,
                SnapshotAssembler snapshotAssembler,
                SnapshotJsonCodec snapshotJsonCodec,
                LocalSnapshotStore localSnapshotStore,
                RuntimeArchitectureAssembler runtimeArchitectureAssembler,
                List<com.mapinboot.core.snapshot.runtime.RuntimeArchitectureCollector> runtimeArchitectureCollectors
        ) {
            return new MapInBootBootstrap(
                    applicationContext, collectionProvider, analysisProvider, collectorAdapters, analysisAdapters, executor,
                    snapshotAssembler, snapshotJsonCodec, localSnapshotStore,
                    runtimeArchitectureAssembler, runtimeArchitectureCollectors);
        }
    }

    static Path resolveSnapshotDirectory(MapInBootProperties.Snapshot snapshot, Path workingDirectory) {
        if (snapshot.isDirectoryConfigured()) {
            return Path.of(snapshot.getDirectory());
        }

        boolean gradleProject = Files.isRegularFile(workingDirectory.resolve("build.gradle"))
                || Files.isRegularFile(workingDirectory.resolve("build.gradle.kts"));
        boolean mavenProject = Files.isRegularFile(workingDirectory.resolve("pom.xml"));
        if (gradleProject == mavenProject) {
            return Path.of("./mapinboot-data/snapshots");
        }
        return Path.of(gradleProject ? "./build/mapinboot-data/snapshots"
                : "./target/mapinboot-data/snapshots");
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping")
    static class MvcRuntimeConfiguration {

        @Bean
        @ConditionalOnMissingBean(MvcBoundaryAnalysisAdapter.class)
        MvcBoundaryAnalysisAdapter mvcBoundaryAnalysisAdapter() {
            return new MvcBoundaryAnalysisAdapter();
        }

        @Bean
        @ConditionalOnMissingBean(EndpointMappingCollectorAdapter.class)
        EndpointMappingCollectorAdapter endpointMappingCollectorAdapter() {
            return new EndpointMappingCollectorAdapter();
        }

        @Bean
        @ConditionalOnMissingBean(MvcRuntimeArchitectureCollector.class)
        MvcRuntimeArchitectureCollector mvcRuntimeArchitectureCollector(ApplicationContext applicationContext) {
            return new MvcRuntimeArchitectureCollector(applicationContext);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping")
    static class MvcWebConfiguration {

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
        @ConditionalOnProperty(prefix = "mapinboot.web", name = "enabled", havingValue = "true", matchIfMissing = true)
        SnapshotController snapshotController(
                MapInBootBootstrap bootstrap, MapInBootProperties properties, Environment environment) {
            return new SnapshotController(bootstrap, properties, environment);
        }

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
        @ConditionalOnProperty(prefix = "mapinboot.web", name = "enabled", havingValue = "true", matchIfMissing = true)
        StatusController statusController(
                MapInBootBootstrap bootstrap, MapInBootProperties properties, Environment environment) {
            return new StatusController(bootstrap, properties, environment);
        }

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
        @ConditionalOnProperty(prefix = "mapinboot.web", name = "enabled", havingValue = "true", matchIfMissing = true)
        MapInBootUiController mapInBootUiController(MapInBootProperties properties) {
            return new MapInBootUiController(properties);
        }

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
        @ConditionalOnProperty(prefix = "mapinboot.web", name = "enabled", havingValue = "true", matchIfMissing = true)
        LoginController loginController(
                MapInBootProperties properties, ObjectProvider<SdkLoginService> loginServiceProvider) {
            return new LoginController(properties, loginServiceProvider);
        }

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
        @ConditionalOnProperty(prefix = "mapinboot.web", name = "enabled", havingValue = "true", matchIfMissing = true)
        @ConditionalOnProperty(prefix = "mapinboot.web", name = "auth-mode", havingValue = "PASSWORD")
        LoginAttemptLimiter loginAttemptLimiter() {
            return new LoginAttemptLimiter();
        }

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
        @ConditionalOnProperty(prefix = "mapinboot.web", name = "enabled", havingValue = "true", matchIfMissing = true)
        @ConditionalOnProperty(prefix = "mapinboot.web", name = "auth-mode", havingValue = "PASSWORD")
        SdkLoginService sdkLoginService(
                MapInBootProperties properties, LoginAttemptLimiter attemptLimiter) {
            return new SdkLoginService(properties, attemptLimiter);
        }

        @Bean
        @Profile("develop")
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
        @ConditionalOnProperty(prefix = "mapinboot.web", name = "enabled", havingValue = "true", matchIfMissing = true)
        DevelopmentDiagnosticController developmentDiagnosticController(MapInBootBootstrap bootstrap) {
            return new DevelopmentDiagnosticController(bootstrap);
        }

        @Bean
        WebAccessInterceptor webAccessInterceptor(MapInBootProperties properties, Environment environment) {
            return new WebAccessInterceptor(properties, environment);
        }

        @Bean
        WebMvcConfigurer mapInBootWebMvcConfigurer(WebAccessInterceptor interceptor) {
            return new WebMvcConfigurer() {
                @Override
                public void addInterceptors(InterceptorRegistry registry) {
                    registry.addInterceptor(interceptor).addPathPatterns(MapInBootWebPaths.MAPPING_PATTERN);
                }
            };
        }
    }
}
