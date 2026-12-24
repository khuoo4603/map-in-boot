package com.mapinboot.starter.education;

import static com.mapinboot.starter.education.EducationFixtureConfiguration.Counters;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.mapinboot.core.analysis.AnalysisProvider;
import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.collection.CollectionProvider;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.graph.GraphBuilder;
import com.mapinboot.starter.analyzer.BeanDependencyAnalysisAdapter;
import com.mapinboot.starter.analyzer.ScopeLifecycleAnalysisAdapter;
import com.mapinboot.starter.autoconfigure.MapInBootAutoConfiguration;
import com.mapinboot.starter.collector.BeanRegistrationCollectorAdapter;
import org.springframework.aop.framework.ProxyFactory;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.core.env.MapPropertySource;

class BeanRegistrationCollectorAdapterTest {
    @TempDir
    Path temporaryDirectory;

    @Test
    void reusesBeanRegistrationNamesAndAliasesWithinOneCollection() {
        CountingBeanFactory beanFactory = new CountingBeanFactory();
        try (GenericApplicationContext context = new GenericApplicationContext(beanFactory)) {
            context.registerBean("inventoryProbe", Marker.class, () -> new Marker("probe"));
            context.refresh();
            beanFactory.resetReads();

            CollectionResult result = new BeanRegistrationCollectorAdapter().collect(
                    new CollectionContext(context, "inventory-probe", "test-instance"));

            assertNotNull(registration(result, "inventoryProbe", "BEAN"));
            assertEquals(1, beanFactory.definitionNameReads);
            assertEquals(1, beanFactory.singletonNameReads);
            assertEquals(1, beanFactory.aliasReads.getOrDefault("inventoryProbe", 0));
        }
    }

    @Test
    void capturesBeanDeclarationsAndOnlyEvidenceBackedDependencyRelations() {
        Counters.reset();
        try (ConfigurableApplicationContext context = startFixture()) {
            assertEquals(0, context.getBeanFactory().getBeanNamesForType(
                    BeanRegistrationCollectorAdapter.class, false, false).length);
            context.getBeanFactory().registerSingleton("fixtureManualSingleton", new Marker("manual"));
            Counters.scopedTargets.set(0);
            Counters.proxyTargetAccesses.set(0);

            BeanRegistrationCollectorAdapter collector = new BeanRegistrationCollectorAdapter();
            CollectionContext collectionContext = new CollectionContext(context, "education-bean-fixture", "test-instance");
            CollectionResult first = collector.collect(collectionContext);
            CollectionResult repeated = collector.collect(collectionContext);
            assertEquals(new TreeSet<>(first.facts().stream().map(Fact::id).toList()),
                    new TreeSet<>(repeated.facts().stream().map(Fact::id).toList()));

            Fact primary = registration(first, "fixturePrimary", "BEAN");
            Fact secondary = registration(first, "fixtureSecondary", "BEAN");
            assertNotNull(primary);
            assertNotNull(secondary);
            assertFalse(primary.subjectKey().equals(secondary.subjectKey()));
            assertEquals("true", primary.attributes().get(MapInBootConstants.FrameworkObjectAttribute.PRIMARY));
            assertEquals(List.of("fixturePrimaryAlias"), values(primary,
                    MapInBootConstants.FrameworkObjectAttribute.ALIAS_COUNT,
                    MapInBootConstants.FrameworkObjectAttribute.ALIAS_PREFIX));

            Fact factory = registration(first, "fixtureLazyFactory", "FACTORY");
            Fact product = registration(first, "fixtureLazyFactory", "FACTORY_PRODUCT");
            assertNotNull(factory);
            assertNotNull(product);
            assertEquals("true", factory.attributes().get(MapInBootConstants.FrameworkObjectAttribute.LAZY));
            assertEquals("singleton", factory.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE));
            assertNotNull(factory.attributes().get(MapInBootConstants.FrameworkObjectAttribute.FACTORY_BEAN_NAME));
            assertTrue(factory.attributes().get(MapInBootConstants.FrameworkObjectAttribute.FACTORY_METHOD)
                    .contains("lazyFactory"));
            assertEquals(EducationFixtureConfiguration.FactoryProduct.class.getName(),
                    product.attributes().get(MapInBootConstants.FrameworkObjectAttribute.PRODUCT_TYPE));
            assertEquals("UNKNOWN", product.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE));
            assertEquals("FACTORY_PRODUCT_UNKNOWN",
                    product.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE_SOURCE));
            assertNull(registration(first, "fixtureUnregisteredStereotype", "BEAN"));
            Fact disconnected = registration(first, "fixtureDisconnected", "BEAN");
            assertNotNull(disconnected);
            assertEquals("APPLICATION", disconnected.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND));
            assertTrue(first.facts().stream()
                    .filter(fact -> MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(
                            fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                    .anyMatch(fact -> "FRAMEWORK".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND))));
            Fact bootAutoConfiguration = registration(first,
                    "org.springframework.boot.autoconfigure.context.ConfigurationPropertiesAutoConfiguration", "BEAN");
            assertNotNull(bootAutoConfiguration);
            assertEquals("FRAMEWORK", bootAutoConfiguration.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND));
            assertNotNull(registration(first, "fixtureManualSingleton", "BEAN"));
            Fact applicationInfrastructure = registration(first, "fixtureApplicationEnvironment", "BEAN");
            assertNotNull(applicationInfrastructure);
            assertEquals("APPLICATION", applicationInfrastructure.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND));

            Fact constructorSite = site(first, "fixtureConstructorInjected", "CONSTRUCTOR_PARAMETER", "0");
            Fact implicitConstructorSite = site(first, "fixtureImplicitConstructor", "CONSTRUCTOR_PARAMETER", "0");
            Fact fieldSite = site(first, "fixtureFieldConsumer", "FIELD", "-1");
            Fact setterSite = site(first, "fixtureSetterConsumer", "METHOD_PARAMETER", "0");
            Fact qualifiedSite = site(first, "fixtureFactoryConsumer", "FACTORY_PARAMETER", "0");
            assertNotNull(constructorSite);
            assertNotNull(implicitConstructorSite);
            assertNotNull(fieldSite);
            assertNotNull(setterSite);
            assertNotNull(qualifiedSite);
            List<Fact> fieldSites = sites(first, "fixtureFieldConsumer");
            assertEquals(1, fieldSites.size(),
                    "unannotated field must not become an injection declaration");
            List<Fact> optionalFields = sites(first, "fixtureOptionalFieldConsumer");
            assertEquals(2, optionalFields.size());
            assertTrue(optionalFields.stream().allMatch(fact -> "false".equals(fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.REQUIRED))));
            assertEquals(List.of("fixtureSecondary"), values(qualifiedSite,
                    MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_COUNT,
                    MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_PREFIX));

            List<Fact> aggregateSites = sites(first, "fixtureAggregateConsumer");
            assertTrue(aggregateSites.stream().anyMatch(fact -> fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.GENERIC_TYPE).startsWith("java.util.List<")));
            assertTrue(aggregateSites.stream().anyMatch(fact -> fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.GENERIC_TYPE).startsWith("java.util.Optional<")
                            && "false".equals(fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.REQUIRED))));
            assertTrue(aggregateSites.stream().anyMatch(fact -> "true".equals(fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.DEFERRED))));
            Fact optionalSite = aggregateSites.stream().filter(fact -> fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.GENERIC_TYPE).startsWith("java.util.Optional<"))
                    .findFirst().orElseThrow();
            Fact deferredSite = aggregateSites.stream().filter(fact -> "true".equals(fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.DEFERRED))).findFirst().orElseThrow();

            List<Fact> overloadedSites = sites(first, "fixtureOverloadedInjection").stream()
                    .filter(fact -> "configure".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.MEMBER_NAME))).toList();
            assertEquals(2, overloadedSites.size());
            assertEquals(2, overloadedSites.stream().map(fact -> fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.MEMBER_DESCRIPTOR)).distinct().count());

            Fact jdkProxy = proxy(first, "fixtureJdkProxy");
            Fact cglibProxy = proxy(first, "fixtureCglibProxy");
            Fact countingProxy = proxy(first, "fixtureCountingProxy");
            Fact scopedProxy = proxy(first, "fixtureRequestScoped");
            assertEquals("JDK", jdkProxy.attributes().get(MapInBootConstants.FrameworkObjectAttribute.PROXY_KIND));
            assertEquals("CGLIB", cglibProxy.attributes().get(MapInBootConstants.FrameworkObjectAttribute.PROXY_KIND));
            assertEquals(EducationFixtureConfiguration.ProxyTarget.class.getName(), jdkProxy.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.PROXY_TARGET_TYPE));
            assertTrue(values(jdkProxy, MapInBootConstants.FrameworkObjectAttribute.PROXY_INTERFACE_COUNT,
                    MapInBootConstants.FrameworkObjectAttribute.PROXY_INTERFACE_PREFIX)
                    .contains(EducationFixtureConfiguration.ProxyContract.class.getName()));
            assertTrue(values(countingProxy, MapInBootConstants.FrameworkObjectAttribute.PROXY_INTERFACE_COUNT,
                    MapInBootConstants.FrameworkObjectAttribute.PROXY_INTERFACE_PREFIX)
                    .contains(EducationFixtureConfiguration.ProxyContract.class.getName()));
            assertEquals("NOT_OBSERVED", countingProxy.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.ADVICE_EXECUTION));
            assertEquals(0, Counters.proxyTargetAccesses.get());
            assertEquals(0, Counters.scopedTargets.get());

            AnalysisReport analysis = analyze(collectionContext, collector);
            assertEquals(AnalysisStatus.READY, analysis.statusByAdapter()
                    .get(MapInBootConstants.AdapterId.STARTER_BEAN_DEPENDENCY), () -> analysis.diagnostics()
                            + " collectionStatuses=" + analysis.collectionReport().statusByAdapter()
                            + " collectionDiagnostics=" + analysis.collectionReport().diagnostics()
                            + " dependencyFacts=" + analysis.collectionReport().facts().stream()
                                    .filter(fact -> MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(
                                            fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                                    .filter(fact -> !values(fact,
                                            MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_COUNT,
                                            MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_PREFIX).isEmpty())
                                    .map(fact -> fact.attributes().get(
                                                    MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)
                                            + "=" + values(fact, MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_COUNT,
                                                    MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_PREFIX))
                                    .toList());
            Fact constructorTarget = registration(first, "fixturePrimary", "BEAN");
            assertRelation(analysis, constructorSite, constructorTarget, MapInBootConstants.FrameworkRelationKind.INJECTS);
            assertRelation(analysis, implicitConstructorSite, registration(first, "fixtureService", "BEAN"),
                    MapInBootConstants.FrameworkRelationKind.INJECTS);
            assertRelation(analysis, fieldSite, constructorTarget, MapInBootConstants.FrameworkRelationKind.INJECTS);
            Fact optionalPresentSite = optionalFields.stream().filter(fact -> "optionalPresent".equals(fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.MEMBER_NAME))).findFirst().orElseThrow();
            Fact optionalMissingSite = optionalFields.stream().filter(fact -> "optionalMissing".equals(fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.MEMBER_NAME))).findFirst().orElseThrow();
            assertRelation(analysis, optionalPresentSite, constructorTarget, MapInBootConstants.FrameworkRelationKind.INJECTS);
            assertFalse(analysis.relations().stream().anyMatch(relation -> optionalMissingSite.subjectKey()
                    .equals(relation.sourceKey()) && List.of(MapInBootConstants.FrameworkRelationKind.INJECTS,
                            MapInBootConstants.FrameworkRelationKind.CANDIDATE_TARGET).contains(
                                    relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            assertRelation(analysis, setterSite, constructorTarget, MapInBootConstants.FrameworkRelationKind.INJECTS);
            assertRelation(analysis, qualifiedSite, secondary, MapInBootConstants.FrameworkRelationKind.INJECTS);
            assertFalse(hasRelation(analysis, qualifiedSite, primary, MapInBootConstants.FrameworkRelationKind.INJECTS));
            assertRelation(analysis, registration(first, "fixtureFactoryConsumer", "BEAN"), secondary,
                    MapInBootConstants.FrameworkRelationKind.MANAGES);
            assertRelation(analysis, factory, product, MapInBootConstants.FrameworkRelationKind.MANAGES);
            assertFalse(analysis.relations().stream().anyMatch(relation ->
                    List.of(optionalSite.subjectKey(), deferredSite.subjectKey()).contains(relation.sourceKey())
                            && List.of(MapInBootConstants.FrameworkRelationKind.INJECTS,
                                    MapInBootConstants.FrameworkRelationKind.CANDIDATE_TARGET)
                                    .contains(relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND))));

            Fact ambiguousSite = site(first, "fixtureAmbiguousConsumer", "FACTORY_PARAMETER", "0");
            List<Fact> ambiguousTargets = first.facts().stream()
                    .filter(fact -> MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                    .filter(fact -> "fixtureAmbiguousOne".equals(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME))
                            || "fixtureAmbiguousTwo".equals(fact.attributes()
                                    .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                    .toList();
            assertEquals(2, ambiguousTargets.size());
            assertTrue(ambiguousTargets.stream().allMatch(target -> hasRelation(analysis, ambiguousSite, target,
                    MapInBootConstants.FrameworkRelationKind.CANDIDATE_TARGET)));
            assertTrue(ambiguousTargets.stream().noneMatch(target -> hasRelation(analysis, ambiguousSite, target,
                    MapInBootConstants.FrameworkRelationKind.INJECTS)));

            Fact conflictSite = site(first, "fixtureQualifierConflict", "FACTORY_PARAMETER", "0");
            assertFalse(first.facts().stream().anyMatch(fact -> "fixtureMissingQualifier".equals(
                    fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME))));
            assertFalse(analysis.relations().stream().anyMatch(relation -> relation.sourceKey()
                    .equals(conflictSite.subjectKey()) && MapInBootConstants.FrameworkRelationKind.INJECTS.equals(
                            relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND))));

            Fact scopedTarget = registration(first, "fixtureRequestScoped", "SCOPED_TARGET");
            assertNotNull(scopedTarget);
            assertRelation(analysis, scopedProxy, scopedTarget, MapInBootConstants.FrameworkRelationKind.PROXY_EXPOSES);
            List<Fact> collectionTargets = first.facts().stream()
                    .filter(fact -> MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(
                            fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                    .filter(fact -> List.of("fixturePrimary", "fixtureSecondary").contains(
                            fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                    .toList();
            Fact collectionSite = aggregateSites.stream().filter(fact -> fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.GENERIC_TYPE).startsWith("java.util.List<"))
                    .findFirst().orElseThrow();
            for (Fact target : collectionTargets) {
                assertRelation(analysis, collectionSite, target, MapInBootConstants.FrameworkRelationKind.INJECTS);
            }
            Fact dependsOnOnly = registration(first, "fixtureDependsOnOnly", "BEAN");
            assertTrue(analysis.relations().stream().anyMatch(relation -> relation.sourceKey()
                    .equals(dependsOnOnly.subjectKey()) && MapInBootConstants.FrameworkRelationKind.DEPENDS_ON.equals(
                            relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            assertFalse(analysis.relations().stream().anyMatch(relation -> relation.sourceKey()
                    .equals(dependsOnOnly.subjectKey()) && MapInBootConstants.FrameworkRelationKind.INJECTS.equals(
                            relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
            Fact controller = registration(first, "frameworkFixtureController", "BEAN");
            assertRelation(analysis, controller, registration(first, "fixtureMapper", "BEAN"),
                    MapInBootConstants.FrameworkRelationKind.MANAGES);
            assertRelation(analysis, controller, registration(first, "fixtureRepository", "BEAN"),
                    MapInBootConstants.FrameworkRelationKind.MANAGES);
            assertEquals(0, Counters.lazyBeans.get());
            assertEquals(0, Counters.prototypes.get());
            assertEquals(0, Counters.factoryBeans.get());
            assertEquals(0, Counters.factoryProducts.get());
            assertTrue(analysis.relations().stream().allMatch(relation -> !relation.evidenceIds().isEmpty()));
            var graph = new GraphBuilder().build(collectionContext.serviceId(), analysis);
            assertEquals(analysis.relations().size(), graph.edges().size());
            assertTrue(graph.nodes().stream().anyMatch(node -> node.id()
                    .equals(registration(first, "fixtureDisconnected", "BEAN").id())));
            Set<String> relationSubjects = analysis.relations().stream()
                    .flatMap(relation -> java.util.stream.Stream.of(relation.sourceKey(), relation.targetKey()))
                    .collect(java.util.stream.Collectors.toSet());
            Fact unrelatedInfrastructure = first.facts().stream()
                    .filter(fact -> MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                    .filter(fact -> List.of("FRAMEWORK", "SDK", "PLATFORM").contains(fact.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND)))
                    .filter(fact -> !relationSubjects.contains(fact.subjectKey())).findFirst().orElseThrow();
            assertTrue(first.facts().contains(unrelatedInfrastructure),
                    "raw registration metadata remains available to analysis consumers");
            assertFalse(graph.nodes().stream().anyMatch(node -> unrelatedInfrastructure.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME).equals(node.attributes()
                            .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME))
                    && unrelatedInfrastructure.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY)
                            .equals(node.attributes().get(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY))));
            assertTrue(graph.nodes().stream().anyMatch(node -> registration(first, "fixtureDisconnected", "BEAN")
                    .attributes().get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)
                    .equals(node.attributes().get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME))));
            assertTrue(graph.nodes().stream().anyMatch(node -> applicationInfrastructure.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)
                    .equals(node.attributes().get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME))));
        }
    }

    @Test
    void preservesScopeAndLifecycleConditionsWithoutActivatingObjects() {
        Counters.reset();
        EducationFixtureConfiguration.LifecycleMetadataBean.constructions.set(0);
        EducationFixtureConfiguration.LifecycleMetadataBean.initialized.set(0);
        EducationFixtureConfiguration.LifecycleMetadataBean.destroyed.set(0);
        EducationFixtureConfiguration.InferredCloseBean.constructions.set(0);
        EducationFixtureConfiguration.SessionLifecycleBean.constructions.set(0);
        try (ConfigurableApplicationContext context = startFixture()) {
            context.getBeanFactory().registerSingleton("fixtureManualSingleton", new Marker("manual"));
            CollectionContext collectionContext = new CollectionContext(context, "education-scope-fixture", "instance");
            BeanRegistrationCollectorAdapter collector = new BeanRegistrationCollectorAdapter();
            CollectionResult first = collector.collect(collectionContext);
            CollectionResult repeated = collector.collect(collectionContext);
            assertEquals(new TreeSet<>(first.facts().stream().map(Fact::id).toList()),
                    new TreeSet<>(repeated.facts().stream().map(Fact::id).toList()));

            assertScope(first, "fixturePrimary", "BEAN", "singleton", "DEFAULT_SCOPE",
                    "CONTAINER_MANAGED_PER_CONTEXT");
            assertScope(first, "fixtureExplicitSingleton", "BEAN", "singleton", "EXPLICIT_SCOPE",
                    "CONTAINER_MANAGED_PER_CONTEXT");
            assertScope(first, "fixturePrototype", "BEAN", "prototype", "EXPLICIT_SCOPE",
                    "PER_LOOKUP_PROTOTYPE_DESTRUCTION_NOT_AUTOMATIC");
            assertScope(first, "fixtureRequestScoped", "SCOPED_TARGET", "request", "EXPLICIT_SCOPE",
                    "CONTAINER_MANAGED_SCOPE");
            assertScope(first, "fixtureSessionScoped", "SCOPED_TARGET", "session", "EXPLICIT_SCOPE",
                    "CONTAINER_MANAGED_SCOPE");
            assertScope(first, "fixtureApplicationScoped", "SCOPED_TARGET", "application", "EXPLICIT_SCOPE",
                    "CONTAINER_MANAGED_SCOPE");
            assertScope(first, "fixtureCustomScoped", "BEAN", "fixture", "EXPLICIT_SCOPE",
                    "CUSTOM_SCOPE_LIFETIME_UNKNOWN");
            assertScope(first, "fixtureManualSingleton", "BEAN", "singleton", "MANUAL_SINGLETON",
                    "MANUAL_REGISTRATION_PER_CONTEXT");

            List<Fact> lifecycle = first.facts().stream().filter(fact ->
                    MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                            && "SPRING_BEAN_LIFECYCLE".equals(fact.attributes()
                                    .get(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND))).toList();
            Fact lifecycleBean = registration(first, "fixtureLifecycle", "BEAN");
            assertLifecycle(lifecycle, lifecycleBean, "INIT_METHOD", "INITIALIZATION",
                    "DECLARED_NOT_OBSERVED");
            assertLifecycle(lifecycle, lifecycleBean, "DESTROY_METHOD", "DESTRUCTION",
                    "CONTEXT_DESTRUCTION_CONDITION");
            Fact prototypeBean = registration(first, "fixturePrototype", "BEAN");
            assertLifecycle(lifecycle, prototypeBean, "DESTROY_METHOD", "DESTRUCTION",
                    "NOT_AUTOMATIC_FOR_PROTOTYPE");

            Fact metadataBean = registration(first, "fixtureLifecycleMetadata", "BEAN");
            assertNotNull(metadataBean);
            assertLifecycle(lifecycle, metadataBean, "FACTORY_METHOD", "CREATION",
                    "DECLARED_NOT_OBSERVED");
            assertLifecycle(lifecycle, metadataBean, "POST_CONSTRUCT", "INITIALIZATION",
                    "DECLARED_NOT_OBSERVED");
            assertLifecycle(lifecycle, metadataBean, "AFTER_PROPERTIES_SET", "INITIALIZATION",
                    "DECLARED_NOT_OBSERVED");
            assertLifecycle(lifecycle, metadataBean, "PRE_DESTROY", "DESTRUCTION",
                    "CONTEXT_DESTRUCTION_CONDITION");
            assertLifecycle(lifecycle, metadataBean, "DISPOSABLE_BEAN_DESTROY", "DESTRUCTION",
                    "CONTEXT_DESTRUCTION_CONDITION");
            assertEquals(5, lifecycle.stream().filter(fact -> metadataBean.subjectKey().equals(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY))).count());
            Fact inferredCloseBean = registration(first, "fixtureInferredClose", "BEAN");
            assertLifecycle(lifecycle, inferredCloseBean, "DESTROY_METHOD", "DESTRUCTION",
                    "CONTEXT_DESTRUCTION_CONDITION");
            assertTrue(lifecycle.stream().filter(fact -> inferredCloseBean.subjectKey().equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY)))
                    .anyMatch(fact -> "BEAN_DEFINITION_INFERRED_DESTROY_METHOD".equals(
                            fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.DECLARATION_SOURCE))));
            Fact sessionLifecycleBean = registration(first, "fixtureSessionLifecycle", "BEAN");
            assertScope(first, "fixtureSessionLifecycle", "BEAN", "session", "EXPLICIT_SCOPE",
                    "CONTAINER_MANAGED_SCOPE");
            assertLifecycle(lifecycle, sessionLifecycleBean, "DESTROY_METHOD", "DESTRUCTION", "SCOPE_END_CONDITION");
            assertFalse(first.facts().stream().anyMatch(fact ->
                    MapInBootConstants.FrameworkObjectKind.SCOPE_DECLARATION.equals(fact.attributes()
                            .get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                            && "SPRING".equals(fact.attributes().get(
                                    MapInBootConstants.FrameworkObjectAttribute.SCOPE_DOMAIN))));
            assertEquals(0, EducationFixtureConfiguration.LifecycleMetadataBean.constructions.get());
            assertEquals(0, EducationFixtureConfiguration.LifecycleMetadataBean.initialized.get());
            assertEquals(0, EducationFixtureConfiguration.LifecycleMetadataBean.destroyed.get());
            assertEquals(0, Counters.scopedTargets.get());
            assertEquals(0, Counters.prototypes.get());
            assertEquals(0, EducationFixtureConfiguration.SessionLifecycleBean.constructions.get());
        }
        assertEquals(0, EducationFixtureConfiguration.LifecycleMetadataBean.constructions.get());
        assertEquals(0, EducationFixtureConfiguration.InferredCloseBean.constructions.get());
        assertEquals(0, EducationFixtureConfiguration.SessionLifecycleBean.constructions.get());
    }

    @Test
    void keepsUnknownFactoryProductTypeUnresolvedWithoutCreatingFactoryOrProduct() {
        Counters.unknownFactories.set(0);
        Counters.unknownFactoryProducts.set(0);
        try (GenericApplicationContext context = new GenericApplicationContext()) {
            context.setId("education-unknown-factory");
            RootBeanDefinition definition = new RootBeanDefinition(EducationFixtureConfiguration.UnknownFactoryBean.class);
            definition.setLazyInit(true);
            context.registerBeanDefinition("fixtureUnknownFactory", definition);
            context.refresh();

            CollectionResult result = new BeanRegistrationCollectorAdapter().collect(
                    new CollectionContext(context, "education-unknown-factory", "instance"));
            Fact product = registration(result, "fixtureUnknownFactory", "FACTORY_PRODUCT");
            assertNotNull(product);
            assertEquals("UNKNOWN", product.attributes().get(MapInBootConstants.FrameworkObjectAttribute.EXPOSED_TYPE));
            assertFalse(EducationFixtureConfiguration.UnknownFactoryBean.class.getName().equals(
                    product.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE)));
            assertEquals(0, Counters.unknownFactories.get());
            assertEquals(0, Counters.unknownFactoryProducts.get());
        }
    }

    @Test
    void keepsUnknownDefaultScopeUnknownInsteadOfAssumingSingleton() {
        try (GenericApplicationContext context = new GenericApplicationContext()) {
            context.setId("education-unknown-scope");
            UnknownScopeDefinition definition = new UnknownScopeDefinition();
            definition.setBeanClass(UnknownScopeBean.class);
            definition.setLazyInit(true);
            context.registerBeanDefinition("fixtureUnknownScope", definition);
            context.refresh();

            CollectionResult result = new BeanRegistrationCollectorAdapter().collect(
                    new CollectionContext(context, "education-unknown-scope", "instance"));
            Fact bean = registration(result, "fixtureUnknownScope", "BEAN");
            assertNotNull(bean);
            assertEquals("UNKNOWN", bean.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE));
            assertEquals("DEFAULT_SCOPE_UNKNOWN",
                    bean.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE_SOURCE));
            assertEquals("UNKNOWN",
                    bean.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE_MANAGEMENT));
        }
    }

    @Test
    void preservesParentOwnershipAndSingletonRegistrationWithoutDuplicateTraversal() {
        try (AnnotationConfigApplicationContext parent = new AnnotationConfigApplicationContext()) {
            parent.setId("education-parent");
            parent.registerBean("fixtureCollision", Marker.class, () -> new Marker("parent"));
            parent.registerBean("fixtureShared", Marker.class, () -> new Marker("shared"));
            parent.registerBean("fixtureParentOnly", ParentOnlyMarker.class, ParentOnlyMarker::new);
            parent.getDefaultListableBeanFactory().registerAlias("fixtureCollision", "fixtureParentAlias");
            parent.refresh();

            try (AnnotationConfigApplicationContext child = new AnnotationConfigApplicationContext()) {
                child.setId("education-child");
                child.setParent(parent);
                child.registerBean("fixtureCollision", Marker.class, () -> new Marker("child"));
                child.registerBean("fixtureParentConsumer", ParentConsumer.class);
                child.refresh();

                BeanRegistrationCollectorAdapter collector = new BeanRegistrationCollectorAdapter();
                CollectionContext collectionContext = new CollectionContext(child, "education-parent-child", "instance");
                CollectionResult result = collector.collect(collectionContext);
                List<Fact> collisions = registration(result.facts(), "fixtureCollision", "BEAN");
                Fact parentBean = collisions.stream()
                        .filter(fact -> values(fact, MapInBootConstants.FrameworkObjectAttribute.ALIAS_COUNT,
                                MapInBootConstants.FrameworkObjectAttribute.ALIAS_PREFIX)
                                .contains("fixtureParentAlias"))
                        .findFirst().orElseThrow();
                Fact childBean = collisions.stream()
                        .filter(fact -> !fact.subjectKey().equals(parentBean.subjectKey())).findFirst().orElseThrow();
                assertFalse(parentBean.subjectKey().equals(childBean.subjectKey()));
                assertEquals(List.of("fixtureParentAlias"), values(parentBean,
                        MapInBootConstants.FrameworkObjectAttribute.ALIAS_COUNT,
                        MapInBootConstants.FrameworkObjectAttribute.ALIAS_PREFIX));
                assertEquals(1, registration(result.facts(), "fixtureShared", "BEAN").size());
                assertSame(parent.getBean("fixtureParentOnly"), child.getBean(ParentConsumer.class).dependency());
                Fact parentSite = site(result, "fixtureParentConsumer", "FIELD", "-1");
                Fact parentDependency = registration(result, "fixtureParentOnly", "BEAN");
                AnalysisReport analysis = analyze(collectionContext, collector);
                assertRelation(analysis, parentSite, parentDependency,
                        MapInBootConstants.FrameworkRelationKind.INJECTS);
            }
        }
    }

    @Test
    void isolatesBrokenMetadataAndKeepsOtherRegistrations() {
        try (GenericApplicationContext context = new GenericApplicationContext()) {
            context.setId("education-broken-metadata");
            context.registerBean("fixtureKept", Marker.class, () -> new Marker("kept"));
            context.refresh();
            context.getDefaultListableBeanFactory().registerBeanDefinition("fixtureBroken", new BrokenDefinition());

            CollectionResult result = new BeanRegistrationCollectorAdapter().collect(
                    new CollectionContext(context, "education-broken-metadata", "instance"));
            assertEquals(AnalysisStatus.PARTIAL, result.status());
            assertNotNull(registration(result, "fixtureKept", "BEAN"));
            assertTrue(result.diagnostics().stream().anyMatch(diagnostic -> diagnostic.summary()
                    .contains("fixtureBroken")));
        }
    }

    @Test
    void keepsStableIdsAcrossReorderedAndRepeatedRegistries() {
        try (AnnotationConfigApplicationContext first = stableContext(false);
                AnnotationConfigApplicationContext second = stableContext(true)) {
            BeanRegistrationCollectorAdapter collector = new BeanRegistrationCollectorAdapter();
            List<String> firstIds = collector.collect(new CollectionContext(first, "education-stable", "one"))
                    .facts().stream().map(Fact::id).sorted().toList();
            List<String> repeatedIds = collector.collect(new CollectionContext(first, "education-stable", "one"))
                    .facts().stream().map(Fact::id).sorted().toList();
            List<String> reorderedIds = collector.collect(new CollectionContext(second, "education-stable", "two"))
                    .facts().stream().map(Fact::id).sorted().toList();
            assertEquals(firstIds, repeatedIds);
            assertEquals(firstIds, reorderedIds);
        }
    }

    @Test
    void keepsRegistrationAndProxyIdentityStableWhenProxyClassChanges() {
        try (GenericApplicationContext jdkContext = proxyContext(false);
                GenericApplicationContext cglibContext = proxyContext(true)) {
            BeanRegistrationCollectorAdapter collector = new BeanRegistrationCollectorAdapter();
            CollectionResult jdk = collector.collect(new CollectionContext(jdkContext, "education-proxy-stable", "one"));
            CollectionResult cglib = collector.collect(new CollectionContext(cglibContext, "education-proxy-stable", "two"));
            Fact jdkRegistration = registration(jdk, "fixtureProxy", "BEAN");
            Fact cglibRegistration = registration(cglib, "fixtureProxy", "BEAN");
            Fact jdkProxy = proxy(jdk, "fixtureProxy");
            Fact cglibProxy = proxy(cglib, "fixtureProxy");
            assertEquals(jdkRegistration.id(), cglibRegistration.id());
            assertEquals(jdkProxy.id(), cglibProxy.id());
            assertEquals("JDK", jdkProxy.attributes().get(MapInBootConstants.FrameworkObjectAttribute.PROXY_KIND));
            assertEquals("CGLIB", cglibProxy.attributes().get(MapInBootConstants.FrameworkObjectAttribute.PROXY_KIND));
        }
    }

    @Test
    void keepsDifferentMethodNamesDistinctWhenTheirParameterDescriptorsMatch() {
        try (GenericApplicationContext context = new GenericApplicationContext()) {
            context.setId("education-same-descriptor-sites");
            context.getDefaultListableBeanFactory().registerSingleton(
                    "fixtureSameDescriptorSites", new SameDescriptorSiteConsumer());
            context.refresh();

            CollectionResult result = new BeanRegistrationCollectorAdapter().collect(
                    new CollectionContext(context, "education-same-descriptor-sites", "instance"));
            List<Fact> sites = sites(result, "fixtureSameDescriptorSites");

            assertEquals(2, sites.size());
            assertEquals(1, sites.stream().map(fact -> fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.MEMBER_DESCRIPTOR)).distinct().count());
            assertEquals(2, sites.stream().map(Fact::subjectKey).distinct().count());
            assertEquals(Set.of("configurePrimary", "configureSecondary"), sites.stream().map(fact -> fact.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.MEMBER_NAME))
                    .collect(java.util.stream.Collectors.toSet()));
        }
    }

    @Test
    void registersAdaptersOnceForNonWebContextsAndHonorsSdkDisablement() {
        try (AnnotationConfigApplicationContext context = autoConfigured(true)) {
            assertEquals(1, context.getBeanFactory().getBeanNamesForType(
                    BeanRegistrationCollectorAdapter.class, false, false).length);
            assertEquals(1, context.getBeanFactory().getBeanNamesForType(
                    BeanDependencyAnalysisAdapter.class, false, false).length);
            assertEquals(1, context.getBeanFactory().getBeanNamesForType(
                    ScopeLifecycleAnalysisAdapter.class, false, false).length);
            CollectionResult result = new BeanRegistrationCollectorAdapter().collect(
                    new CollectionContext(context, "education-non-web", "instance"));
            Fact bootstrap = registration(result, "mapInBootBootstrap", "BEAN");
            assertNotNull(bootstrap);
            assertEquals("SDK", bootstrap.attributes()
                    .get(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND));
        }
        try (AnnotationConfigApplicationContext context = autoConfigured(false)) {
            assertEquals(0, context.getBeanFactory().getBeanNamesForType(
                    BeanRegistrationCollectorAdapter.class, false, false).length);
            assertEquals(0, context.getBeanFactory().getBeanNamesForType(
                    BeanDependencyAnalysisAdapter.class, false, false).length);
            assertEquals(0, context.getBeanFactory().getBeanNamesForType(
                    ScopeLifecycleAnalysisAdapter.class, false, false).length);
        }
    }

    private ConfigurableApplicationContext startFixture() {
        SpringApplication application = new SpringApplication(EducationFixtureConfiguration.Application.class);
        application.setWebApplicationType(WebApplicationType.SERVLET);
        application.setDefaultProperties(Map.of(
                "spring.application.name", "education-bean-fixture",
                "spring.main.banner-mode", "off",
                "server.port", "0",
                "server.servlet.context-path", "/fixture-app",
                "mapinboot.enabled", "false",
                "mapinboot.snapshot.directory", temporaryDirectory.resolve("snapshots").toString(),
                "logging.level.root", "OFF"));
        return application.run();
    }

    private AnnotationConfigApplicationContext autoConfigured(boolean enabled) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.setId("education-auto-configured");
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("education", Map.of(
                "mapinboot.enabled", Boolean.toString(enabled),
                "mapinboot.snapshot.directory", temporaryDirectory.resolve("autoconfig-" + enabled).toString())));
        context.register(MapInBootAutoConfiguration.class);
        context.refresh();
        return context;
    }

    private AnnotationConfigApplicationContext stableContext(boolean reverse) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.setId("education-stable-context");
        if (reverse) {
            context.registerBean("fixtureBeta", Marker.class, () -> new Marker("beta"));
            context.registerBean("fixtureAlpha", Marker.class, () -> new Marker("alpha"));
        } else {
            context.registerBean("fixtureAlpha", Marker.class, () -> new Marker("alpha"));
            context.registerBean("fixtureBeta", Marker.class, () -> new Marker("beta"));
        }
        context.refresh();
        return context;
    }

    private GenericApplicationContext proxyContext(boolean cglib) {
        GenericApplicationContext context = new GenericApplicationContext();
        context.setId("education-proxy-context");
        ProxyFactory factory = new ProxyFactory(new EducationFixtureConfiguration.ProxyTarget());
        factory.setInterfaces(EducationFixtureConfiguration.ProxyContract.class);
        factory.setProxyTargetClass(cglib);
        context.getDefaultListableBeanFactory().registerSingleton("fixtureProxy", factory.getProxy());
        context.refresh();
        return context;
    }

    private AnalysisReport analyze(CollectionContext context, BeanRegistrationCollectorAdapter collector) {
        var report = new CollectionProvider().execute(context, List.of(collector));
        return new AnalysisProvider().execute(new AnalysisContext(report, context.serviceId()),
                List.of(new BeanDependencyAnalysisAdapter()));
    }

    private Fact registration(CollectionResult result, String name, String role) {
        return registration(result.facts(), name, role).stream().findFirst().orElse(null);
    }

    private List<Fact> registration(List<Fact> facts, String name, String role) {
        return facts.stream().filter(fact -> MapInBootConstants.FactType.FRAMEWORK_OBJECT.equals(fact.type()))
                .filter(fact -> MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION.equals(
                        fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                .filter(fact -> name.equals(fact.attributes()
                        .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                .filter(fact -> role.equals(fact.attributes()
                        .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE))).toList();
    }

    private void assertScope(CollectionResult result, String name, String role, String scope, String source,
                             String management) {
        Fact fact = registration(result, name, role);
        assertNotNull(fact, name + " 등록 Fact 부재");
        assertEquals("SPRING", fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE_DOMAIN));
        assertEquals(scope, fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE));
        assertEquals(source, fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE_SOURCE));
        assertEquals(management,
                fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SCOPE_MANAGEMENT));
    }

    private void assertLifecycle(List<Fact> declarations, Fact owner, String callbackKind, String lifecycleKind,
                                 String managementCondition) {
        Fact declaration = declarations.stream().filter(fact -> owner.subjectKey().equals(fact.attributes().get(
                        MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY)))
                .filter(fact -> callbackKind.equals(fact.attributes().get(
                        MapInBootConstants.FrameworkObjectAttribute.CALLBACK_KIND)))
                .filter(fact -> lifecycleKind.equals(fact.attributes().get(
                        MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_KIND)))
                .findFirst().orElse(null);
        assertNotNull(declaration, owner.attributes().get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)
                + " lifecycle declaration " + callbackKind);
        assertEquals(managementCondition, declaration.attributes().get(
                MapInBootConstants.FrameworkObjectAttribute.MANAGEMENT_CONDITION));
        assertEquals("NOT_OBSERVED", declaration.attributes().get(
                MapInBootConstants.FrameworkObjectAttribute.EXECUTION_STATUS));
    }

    private Fact site(CollectionResult result, String registrationName, String kind, String index) {
        return sites(result, registrationName).stream()
                .filter(fact -> kind.equals(fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND)))
                .filter(fact -> index.equals(fact.attributes()
                        .get(MapInBootConstants.FrameworkObjectAttribute.PARAMETER_INDEX)))
                .findFirst().orElse(null);
    }

    private List<Fact> sites(CollectionResult result, String registrationName) {
        Set<String> ownerKeys = registration(result.facts(), registrationName, "BEAN").stream()
                .map(Fact::subjectKey).collect(java.util.stream.Collectors.toSet());
        ownerKeys.addAll(registration(result.facts(), registrationName, "SCOPED_TARGET").stream()
                .map(Fact::subjectKey).collect(java.util.stream.Collectors.toSet()));
        return result.facts().stream()
                .filter(fact -> MapInBootConstants.FrameworkObjectKind.INJECTION_SITE.equals(
                        fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                .filter(fact -> ownerKeys.contains(fact.attributes().get("ownerSubjectKey"))).toList();
    }

    private Fact proxy(CollectionResult result, String beanName) {
        return result.facts().stream()
                .filter(fact -> MapInBootConstants.FrameworkObjectKind.PROXY_EXPOSURE.equals(
                        fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND)))
                .filter(fact -> beanName.equals(fact.attributes()
                        .get(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME)))
                .findFirst().orElse(null);
    }

    private void assertRelation(AnalysisReport report, Fact source, Fact target, String kind) {
        assertTrue(hasRelation(report, source, target, kind), () -> "관계 부재: " + kind + "; " + source + " → " + target);
    }

    private boolean hasRelation(AnalysisReport report, Fact source, Fact target, String kind) {
        if (source == null || target == null) {
            return false;
        }
        return report.relations().stream().anyMatch(relation -> source.subjectKey().equals(relation.sourceKey())
                && target.subjectKey().equals(relation.targetKey())
                && kind.equals(relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND)));
    }

    private List<String> values(Fact fact, String countKey, String prefix) {
        int count = Integer.parseInt(fact.attributes().getOrDefault(countKey, "0"));
        java.util.ArrayList<String> values = new java.util.ArrayList<>();
        for (int index = 0; index < count; index++) {
            if (fact.attributes().containsKey(prefix + index)) {
                values.add(fact.attributes().get(prefix + index));
            }
        }
        return List.copyOf(values);
    }

    private record Marker(String name) {
    }

    private static final class CountingBeanFactory extends DefaultListableBeanFactory {
        private int definitionNameReads;
        private int singletonNameReads;
        private final Map<String, Integer> aliasReads = new java.util.HashMap<>();

        @Override
        public String[] getBeanDefinitionNames() {
            definitionNameReads++;
            return super.getBeanDefinitionNames();
        }

        @Override
        public String[] getSingletonNames() {
            singletonNameReads++;
            return super.getSingletonNames();
        }

        @Override
        public String[] getAliases(String name) {
            aliasReads.merge(name, 1, Integer::sum);
            return super.getAliases(name);
        }

        private void resetReads() {
            definitionNameReads = 0;
            singletonNameReads = 0;
            aliasReads.clear();
        }
    }

    private static final class ParentOnlyMarker {
    }

    private static final class UnknownScopeBean {
    }

    private static final class UnknownScopeDefinition extends RootBeanDefinition {
        @Override
        public boolean isSingleton() {
            return false;
        }
    }

    private static final class ParentConsumer {
        @org.springframework.beans.factory.annotation.Autowired
        private ParentOnlyMarker dependency;

        ParentOnlyMarker dependency() {
            return dependency;
        }
    }

    private static final class SameDescriptorSiteConsumer {
        @org.springframework.beans.factory.annotation.Autowired(required = false)
        void configurePrimary(List<String> ignored) {
        }

        @org.springframework.beans.factory.annotation.Autowired(required = false)
        void configureSecondary(List<String> ignored) {
        }
    }

    private static final class BrokenDefinition extends RootBeanDefinition {
        @Override
        public String getBeanClassName() {
            throw new IllegalStateException("fixture metadata failure");
        }
    }
}
