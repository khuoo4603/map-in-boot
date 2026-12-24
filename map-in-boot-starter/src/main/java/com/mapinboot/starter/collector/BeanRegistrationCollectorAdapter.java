package com.mapinboot.starter.collector;

import com.mapinboot.core.collection.AbstractCollectorAdapter;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.graph.StableIdGenerator;
import java.lang.annotation.Annotation;
import java.lang.invoke.MethodType;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.springframework.aop.framework.Advised;
import org.springframework.aop.scope.ScopedProxyFactoryBean;
import org.springframework.aop.support.AopUtils;
import org.springframework.beans.factory.FactoryBean;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.AbstractBeanDefinition;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.ResolvableType;
import org.springframework.util.ClassUtils;

// Spring Bean 등록·선언·Proxy 메타데이터 수집
public class BeanRegistrationCollectorAdapter extends AbstractCollectorAdapter {
    private static final String SCOPED_TARGET_PREFIX = "scopedTarget.";
    private static final String FACTORY_ROLE = "FACTORY";
    private static final String PRODUCT_ROLE = "FACTORY_PRODUCT";
    private static final String BEAN_ROLE = "BEAN";
    private static final String SCOPED_TARGET_ROLE = "SCOPED_TARGET";
    private static final String AUTOWIRED = "org.springframework.beans.factory.annotation.Autowired";
    private static final String INJECT = "jakarta.inject.Inject";
    private static final String RESOURCE = "jakarta.annotation.Resource";
    private static final String QUALIFIER = "org.springframework.beans.factory.annotation.Qualifier";
    private static final String NAMED = "jakarta.inject.Named";

    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public BeanRegistrationCollectorAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION, "Spring Bean 등록·의존성·Proxy 메타데이터 수집",
                Set.of(MapInBootConstants.FactType.FRAMEWORK_OBJECT));
    }

    // Spring Context별 Bean 등록·주입·Proxy Fact 수집
    @Override
    public CollectionResult collect(CollectionContext context) {
        if (context == null || context.applicationContext() == null || context.serviceId() == null
                || context.serviceId().isBlank()) {
            return CollectionResult.unavailable(id(), "Bean 수집 실행 문맥 또는 서비스 식별 정보 부재");
        }

        MvcContextInventory.Inventory inventory;
        try {
            inventory = MvcContextInventory.find(context.applicationContext());
        } catch (RuntimeException exception) {
            return new CollectionResult(id(), List.of(), List.of(), AnalysisStatus.UNKNOWN,
                    List.of(diagnostic(ErrorCode.ADAPTER_FAILED, "ApplicationContext 목록 조회 실패")));
        }

        List<Fact> facts = new ArrayList<>();
        List<Evidence> evidence = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        boolean partial = !inventory.complete();
        if (!inventory.complete()) {
            diagnostics.add(diagnostic(ErrorCode.ADAPTER_FAILED, "Dispatcher 하위 Context 목록 일부 조회 실패"));
        }

        Map<ApplicationContext, Owner> owners = owners(inventory, context.applicationContext(), diagnostics);
        partial |= owners.values().stream().anyMatch(owner -> owner.confidence().equals("UNKNOWN"));
        int nameDiagnostics = diagnostics.size();
        Set<String> knownRegistrationNames = knownRegistrationNames(inventory, diagnostics);
        partial |= diagnostics.size() > nameDiagnostics;
        for (ApplicationContext applicationContext : inventory.contexts()) {
            Owner owner = owners.get(applicationContext);
            if (owner == null) {
                partial = true;
                continue;
            }
            if (!(applicationContext instanceof ConfigurableApplicationContext configurable)) {
                partial = true;
                diagnostics.add(diagnostic(ErrorCode.INVALID_STATE, "Configurable BeanFactory 미지원 Context"));
                continue;
            }
            ConfigurableListableBeanFactory beanFactory;
            try {
                beanFactory = configurable.getBeanFactory();
            } catch (RuntimeException exception) {
                partial = true;
                diagnostics.add(diagnostic(ErrorCode.ADAPTER_FAILED, "BeanFactory 조회 실패: " + owner.contextId()));
                continue;
            }

            Set<String> names = new TreeSet<>();
            try {
                names.addAll(Arrays.asList(beanFactory.getBeanDefinitionNames()));
                names.addAll(Arrays.asList(beanFactory.getSingletonNames()));
            } catch (RuntimeException exception) {
                partial = true;
                diagnostics.add(diagnostic(ErrorCode.ADAPTER_FAILED, "Bean 등록명 조회 실패: " + owner.contextId()));
                continue;
            }

            for (String actualName : names) {
                if (actualName.startsWith("&")) {
                    continue;
                }
                if (owner.ambiguousNames().contains(actualName)) {
                    continue;
                }
                int diagnosticStart = diagnostics.size();
                try {
                    partial |= collectRegistration(context.serviceId(), owner, beanFactory, actualName,
                            knownRegistrationNames, facts, evidence, diagnostics);
                } catch (RuntimeException | LinkageError exception) {
                    partial = true;
                    diagnostics.add(diagnostic(ErrorCode.ADAPTER_FAILED,
                            "Bean 등록 메타데이터 처리 실패: " + owner.contextId() + ":" + actualName));
                }
                partial |= diagnostics.size() > diagnosticStart;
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

    private Map<ApplicationContext, Owner> owners(
            MvcContextInventory.Inventory inventory,
            ApplicationContext root,
            List<AdapterDiagnostic> diagnostics) {
        Map<String, List<ApplicationContext>> byScope = new TreeMap<>();
        for (ApplicationContext context : inventory.contexts()) {
            byScope.computeIfAbsent(MvcContextInventory.contextScope(inventory, context), ignored -> new ArrayList<>())
                    .add(context);
        }

        Map<ApplicationContext, Owner> result = new IdentityHashMap<>();
        for (Map.Entry<String, List<ApplicationContext>> entry : byScope.entrySet()) {
            List<ApplicationContext> collisions = entry.getValue();
            Map<ApplicationContext, Set<String>> namesByContext = new IdentityHashMap<>();
            Map<String, Integer> nameCounts = new TreeMap<>();
            for (ApplicationContext context : collisions) {
                Set<String> names = localNames(context);
                namesByContext.put(context, names);
                names.forEach(name -> nameCounts.merge(name, 1, Integer::sum));
            }
            boolean ambiguous = collisions.size() > 1;
            Set<String> duplicateNames = nameCounts.entrySet().stream()
                    .filter(name -> name.getValue() > 1).map(Map.Entry::getKey)
                    .collect(java.util.stream.Collectors.toCollection(TreeSet::new));
            if (ambiguous) {
                diagnostics.add(diagnostic(ErrorCode.INVALID_STATE,
                        "Context owner ID 충돌: " + entry.getKey() + "; 중복 Bean 등록은 식별 보류"));
            }
            for (ApplicationContext context : collisions) {
                String contextId = MvcContextInventory.contextScope(inventory, context);
                String confidence = ambiguous ? "UNKNOWN" : "CONFIRMED";
                Set<String> skipped = ambiguous ? duplicateNames : Set.of();
                result.put(context, new Owner(context, contextId, contextId, confidence,
                        parentKeys(context, inventory, root), skipped));
            }
        }
        return result;
    }

    private Set<String> localNames(ApplicationContext context) {
        if (!(context instanceof ConfigurableApplicationContext configurable)) {
            return Set.of();
        }
        try {
            ConfigurableListableBeanFactory factory = configurable.getBeanFactory();
            Set<String> names = new TreeSet<>(Arrays.asList(factory.getBeanDefinitionNames()));
            names.addAll(Arrays.asList(factory.getSingletonNames()));
            return names;
        } catch (RuntimeException exception) {
            return Set.of();
        }
    }

    private List<String> parentKeys(
            ApplicationContext context, MvcContextInventory.Inventory inventory, ApplicationContext root) {
        List<String> keys = new ArrayList<>();
        ApplicationContext parent = context.getParent();
        while (parent != null && inventory.contexts().contains(parent)) {
            keys.add(MvcContextInventory.contextScope(inventory, parent));
            if (parent == root) {
                break;
            }
            parent = parent.getParent();
        }
        return List.copyOf(keys);
    }

    private boolean collectRegistration(
            String serviceId,
            Owner owner,
            ConfigurableListableBeanFactory beanFactory,
            String actualName,
            Set<String> knownRegistrationNames,
            List<Fact> facts,
            List<Evidence> evidence,
            List<AdapterDiagnostic> diagnostics) {
        BeanDefinition definition = beanFactory.containsBeanDefinition(actualName)
                ? beanFactory.getBeanDefinition(actualName) : null;
        Object singleton = beanFactory.getSingleton(actualName);
        Class<?> singletonType = singleton == null ? null : AopUtils.getTargetClass(singleton);
        Method factoryMethod = factoryMethod(definition, beanFactory);
        Class<?> factoryType = factoryType(beanFactory, definition, singleton, factoryMethod);
        boolean scopedProxyDefinition = definition != null
                && ScopedProxyFactoryBean.class.getName().equals(definition.getBeanClassName());
        boolean factoryBean = !scopedProxyDefinition && factoryType != null
                && FactoryBean.class.isAssignableFrom(factoryType);
        Class<?> exposedType = factoryBean ? productType(factoryType)
                : scopedProxyDefinition ? safeType(beanFactory, SCOPED_TARGET_PREFIX + actualName,
                        diagnostics, owner.contextId())
                        : safeType(beanFactory, actualName, diagnostics, owner.contextId());
        Class<?> metadataFactoryType = scopedProxyDefinition ? null : factoryType;
        String publicName = actualName.startsWith(SCOPED_TARGET_PREFIX)
                ? actualName.substring(SCOPED_TARGET_PREFIX.length()) : actualName;
        List<String> aliases = aliases(beanFactory, publicName);
        String declaredType = scopedProxyDefinition ? className(exposedType)
                : factoryMethod != null ? factoryMethod.getGenericReturnType().getTypeName()
                : definition == null ? className(singletonType) : value(definition.getBeanClassName(), className(singletonType));
        List<String> dependsOn = definition == null || definition.getDependsOn() == null
                ? List.of() : Arrays.stream(definition.getDependsOn()).sorted().toList();
        List<String> dependencies = safeDependencies(beanFactory, actualName, knownRegistrationNames,
                diagnostics, owner.contextId());
        String role = actualName.startsWith(SCOPED_TARGET_PREFIX) ? SCOPED_TARGET_ROLE
                : factoryBean ? FACTORY_ROLE : BEAN_ROLE;
        String registrationInfrastructure = infrastructureKind(definition, exposedType, factoryType, factoryMethod);
        String primaryType = factoryBean ? factoryType.getName() : className(exposedType == null ? singletonType : exposedType);
        Map<String, String> attributes = registrationAttributes(owner, actualName, publicName, role, declaredType,
                primaryType, exposedType, metadataFactoryType,
                factoryBean ? productType(factoryType) : null,
                definition, singleton != null, aliases, dependsOn, dependencies, factoryBean,
                factoryMethod == null ? null : methodSignature(factoryMethod), registrationInfrastructure);
        String subjectKey = registrationKey(serviceId, owner.ownerKey(), publicName, role);
        addFact(serviceId, subjectKey, MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION,
                attributes, owner.contextId() + ":" + publicName, "Spring Bean 등록 메타데이터", facts, evidence);

        if (factoryBean) {
            String productKey = registrationKey(serviceId, owner.ownerKey(), publicName, PRODUCT_ROLE);
            Map<String, String> productAttributes = registrationAttributes(owner, actualName, publicName, PRODUCT_ROLE,
                    factoryMethod == null ? className(factoryType) : factoryMethod.getGenericReturnType().getTypeName(),
                    className(exposedType), exposedType, factoryType,
                    productType(factoryType), definition, false, aliases,
                    List.of(), List.of(), true,
                    factoryMethod == null ? null : methodSignature(factoryMethod), registrationInfrastructure);
            addFact(serviceId, productKey, MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION,
                    productAttributes, owner.contextId() + ":" + publicName, "FactoryBean 상품 노출 메타데이터",
                    facts, evidence);
            int productIndex = facts.size() - 1;
            Fact productFact = facts.get(productIndex);
            Map<String, String> productUnknownState = new TreeMap<>(productFact.attributes());
            productUnknownState.put(MapInBootConstants.FrameworkObjectAttribute.INSTANTIATED, "UNKNOWN");
            facts.set(productIndex, new Fact(productFact.id(), productFact.type(), productFact.subjectKey(),
                    productUnknownState, productFact.evidenceIds()));
        }

        Class<?> inspectType = scopedProxyDefinition ? exposedType
                : singletonType != null ? singletonType : exposedType;
        if (factoryBean) {
            inspectType = factoryType;
        }
        boolean applicationRegistration = "APPLICATION".equals(
                attributes.get(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND));
        int injectionFactStart = facts.size();
        if (applicationRegistration && factoryMethod != null) {
            addMethodSites(serviceId, owner, subjectKey, factoryMethod, "FACTORY_PARAMETER", facts, evidence);
            collectInjectionSites(serviceId, owner, subjectKey, inspectType, false, facts, evidence);
        } else if (applicationRegistration && (definition == null || definition.getFactoryMethodName() == null)) {
            collectInjectionSites(serviceId, owner, subjectKey, inspectType, true, facts, evidence);
        }
        String constructorMemberDescriptor = factoryMethod == null && inspectType != null
                ? constructorDescriptor(subjectKey, inspectType, facts.subList(injectionFactStart, facts.size()))
                : null;

        if (scopedProxyDefinition || (!factoryBean && singleton != null && AopUtils.isAopProxy(singleton))) {
            addProxyFact(serviceId, owner, publicName, role, subjectKey, singleton, beanFactory,
                    scopedProxyDefinition, exposedType, facts, evidence);
        }
        if (applicationRegistration && !PRODUCT_ROLE.equals(role) && !scopedProxyDefinition && definition != null) {
            addLifecycleDeclarations(serviceId, owner, publicName, role, subjectKey, definition,
                    factoryMethod, inspectType, constructorMemberDescriptor, facts, evidence);
        }
        if (definition != null && definition.getFactoryMethodName() != null && factoryMethod == null
                && !isFrameworkRegistration(actualName, definition, beanFactory)) {
            diagnostics.add(diagnostic(ErrorCode.INVALID_STATE,
                    "Bean Factory Method 선언 조회 불확실: " + owner.contextId() + ":" + actualName));
            return true;
        }
        return false;
    }

    private Map<String, String> registrationAttributes(
            Owner owner,
            String actualName,
            String publicName,
            String role,
            String declaredType,
            String exposedTypeName,
            Class<?> exposedType,
            Class<?> factoryType,
            Class<?> productType,
            BeanDefinition definition,
            boolean instantiated,
            List<String> aliases,
            List<String> dependsOn,
            List<String> dependencies,
            boolean factoryBean,
            String method,
            String infrastructureKind) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
        attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, owner.confidence());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, owner.ownerKey());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME, publicName);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.ACTUAL_REGISTRATION_NAME, actualName);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE, role);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE, value(declaredType, "UNKNOWN"));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.EXPOSED_TYPE, value(exposedTypeName, "UNKNOWN"));
        String scope = PRODUCT_ROLE.equals(role) ? "UNKNOWN" : scope(definition, instantiated ? Boolean.TRUE : null);
        String scopeSource = PRODUCT_ROLE.equals(role) ? "FACTORY_PRODUCT_UNKNOWN"
                : scopeSource(definition, instantiated);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.SCOPE, scope);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.SCOPE_DOMAIN, "SPRING");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.SCOPE_SOURCE, scopeSource);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.SCOPE_MANAGEMENT,
                scopeManagement(scope, scopeSource));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.PRIMARY,
                Boolean.toString(definition != null && definition.isPrimary()));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.AUTOWIRE_CANDIDATE,
                Boolean.toString(definition == null || definition.isAutowireCandidate()));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.LAZY,
                Boolean.toString(definition != null && definition.isLazyInit()));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.SYNTHETIC,
                Boolean.toString(definition instanceof AbstractBeanDefinition abstractDefinition
                        && abstractDefinition.isSynthetic()));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.INSTANTIATED, Boolean.toString(instantiated));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.FACTORY_BEAN, Boolean.toString(factoryBean));
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND, infrastructureKind);
        if (method != null) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.FACTORY_METHOD, method);
        }
        if (definition != null && definition.getFactoryMethodName() != null) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.FACTORY_METHOD_NAME,
                    definition.getFactoryMethodName());
        }
        if (definition != null && definition.getFactoryBeanName() != null) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.FACTORY_BEAN_NAME,
                    definition.getFactoryBeanName());
        }
        Class<?> identityType = role.equals(PRODUCT_ROLE) ? exposedType
                : factoryType != null ? factoryType : exposedType;
        if (identityType != null) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE, identityType.getName());
            addTypes(attributes, identityType);
        }
        if (productType != null) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.PRODUCT_TYPE, productType.getName());
        }
        addValues(attributes, MapInBootConstants.FrameworkObjectAttribute.ALIAS_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.ALIAS_PREFIX, aliases);
        addValues(attributes, MapInBootConstants.FrameworkObjectAttribute.DEPENDS_ON_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.DEPENDS_ON_PREFIX, dependsOn);
        addValues(attributes, MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_PREFIX, dependencies);
        addValues(attributes, MapInBootConstants.FrameworkObjectAttribute.PARENT_OWNER_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.PARENT_OWNER_PREFIX, owner.parentOwnerKeys());
        return attributes;
    }

    private void collectInjectionSites(
            String serviceId,
            Owner owner,
            String registrationKey,
            Class<?> targetType,
            boolean includeConstructor,
            List<Fact> facts,
            List<Evidence> evidence) {
        if (targetType == null) {
            return;
        }
        TreeMap<String, InjectionSite> sites = new TreeMap<>();
        List<Class<?>> hierarchy = new ArrayList<>();
        for (Class<?> current = targetType; current != null && current != Object.class; current = current.getSuperclass()) {
            hierarchy.add(current);
        }
        for (Class<?> current : hierarchy) {
            Arrays.stream(current.getDeclaredFields()).sorted(Comparator.comparing(Field::getName))
                    .filter(this::isInjectionAnnotated).forEach(field -> {
                        Type genericType = field.getGenericType();
                        String descriptor = field.getType().descriptorString();
                        sites.putIfAbsent(siteFingerprint(current, field.getName(), descriptor, genericType, -1),
                                new InjectionSite("FIELD", current, field.getName(), genericType,
                                        descriptor, -1, required(field.getAnnotations()), qualifiers(field.getAnnotations())));
                    });

            Arrays.stream(current.getDeclaredMethods()).filter(method -> !method.isBridge() && !method.isSynthetic())
                    .sorted(Comparator.comparing(this::methodSignature)).filter(this::isInjectionAnnotated)
                    .forEach(method -> addMethodSites(sites, method, "METHOD"));
        }

        if (includeConstructor) {
            Constructor<?>[] constructors = targetType.getDeclaredConstructors();
            List<Constructor<?>> selected = Arrays.stream(constructors).filter(this::isInjectionAnnotated)
                    .sorted(Comparator.comparing(this::constructorSignature)).toList();
            if (selected.isEmpty() && constructors.length == 1 && constructors[0].getParameterCount() > 0) {
                selected = List.of(constructors[0]);
            }
            for (Constructor<?> constructor : selected) {
                addConstructorSites(sites, constructor);
            }
        }

        addSiteFacts(serviceId, owner, registrationKey, sites.values(),
                "Spring 주입 지점 선언", facts, evidence);
    }

    private void addConstructorSites(Map<String, InjectionSite> sites, Constructor<?> constructor) {
        Parameter[] parameters = constructor.getParameters();
        String descriptor = MethodType.methodType(void.class, constructor.getParameterTypes()).descriptorString();
        boolean required = required(constructor.getAnnotations());
        for (int index = 0; index < parameters.length; index++) {
            Parameter parameter = parameters[index];
            sites.putIfAbsent(siteFingerprint(constructor.getDeclaringClass(), "<init>", descriptor,
                            parameter.getParameterizedType(), index),
                    new InjectionSite("CONSTRUCTOR_PARAMETER", constructor.getDeclaringClass(), "<init>",
                            parameter.getParameterizedType(), descriptor, index,
                            required, qualifiers(parameter.getAnnotations())));
        }
    }

    private void addMethodSites(TreeMap<String, InjectionSite> sites, Method method, String kind) {
        Parameter[] parameters = method.getParameters();
        if (parameters.length == 0) {
            return;
        }
        boolean required = required(method.getAnnotations());
        for (int index = 0; index < parameters.length; index++) {
            Parameter parameter = parameters[index];
            String descriptor = MethodType.methodType(method.getReturnType(), method.getParameterTypes())
                    .descriptorString();
            sites.putIfAbsent(siteFingerprint(method.getDeclaringClass(), method.getName(), descriptor,
                            parameter.getParameterizedType(), index),
                    new InjectionSite(kind.equals("FACTORY_PARAMETER") ? kind : "METHOD_PARAMETER",
                            method.getDeclaringClass(), method.getName(), parameter.getParameterizedType(),
                            descriptor, index, required, qualifiers(parameter.getAnnotations())));
        }
    }

    private void addMethodSites(
            String serviceId,
            Owner owner,
            String registrationKey,
            Method method,
            String kind,
            List<Fact> facts,
            List<Evidence> evidence) {
        TreeMap<String, InjectionSite> sites = new TreeMap<>();
        addMethodSites(sites, method, kind);
        addSiteFacts(serviceId, owner, registrationKey, sites.values(),
                "Bean Factory Method 매개변수 선언", facts, evidence);
    }

    private void addSiteFacts(
            String serviceId,
            Owner owner,
            String registrationKey,
            Collection<InjectionSite> sites,
            String summary,
            List<Fact> facts,
            List<Evidence> evidence) {
        for (InjectionSite site : sites) {
            TypeResolution type = dependencyType(site.genericType());
            String descriptor = siteDescriptor(site);
            String subjectKey = idGenerator.structuralKey("framework-injection-site", serviceId, registrationKey,
                    site.kind(), site.declaringClass().getName(), site.memberName(), descriptor,
                    Integer.toString(site.parameterIndex()));
            Map<String, String> attributes = new TreeMap<>();
            attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                    MapInBootConstants.FrameworkObjectKind.INJECTION_SITE);
            attributes.put(MapInBootConstants.FactAttribute.SITE_KEY, subjectKey);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
            attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, owner.confidence());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, owner.ownerKey());
            attributes.put("ownerSubjectKey", registrationKey);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND, site.kind());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARING_CLASS, site.declaringClass().getName());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_NAME, site.memberName());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_DESCRIPTOR, descriptor);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.PARAMETER_INDEX,
                    Integer.toString(site.parameterIndex()));
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.GENERIC_TYPE, site.genericType().getTypeName());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_TYPE,
                    type.targetType() == null ? "UNKNOWN" : type.targetType().getName());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.REQUIRED,
                    Boolean.toString(site.required() && !type.optional()));
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DEFERRED, Boolean.toString(type.deferred()));
            addValues(attributes, MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_COUNT,
                    MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_PREFIX, site.qualifiers());
            String evidenceId = evidenceId(serviceId, subjectKey);
            facts.add(new Fact(idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, subjectKey),
                    MapInBootConstants.FactType.FRAMEWORK_OBJECT, subjectKey, attributes, List.of(evidenceId)));
            evidence.add(new Evidence(evidenceId, EvidenceSource.DECLARATION,
                    site.declaringClass().getName() + "#" + site.memberName() + descriptor, summary));
        }
    }

    private void addProxyFact(
            String serviceId,
            Owner owner,
            String beanName,
            String role,
            String registrationKey,
            Object singleton,
            ConfigurableListableBeanFactory beanFactory,
            boolean scopedProxyDefinition,
            Class<?> knownTargetType,
            List<Fact> facts,
            List<Evidence> evidence) {
        String scopedTargetName = SCOPED_TARGET_PREFIX + beanName;
        boolean scoped = scopedProxyDefinition && beanFactory.containsBeanDefinition(scopedTargetName);
        Class<?> targetType = singleton == null ? knownTargetType : AopUtils.getTargetClass(singleton);
        Object targetClassSetting = scopedProxyDefinition && beanFactory.containsBeanDefinition(beanName)
                ? beanFactory.getBeanDefinition(beanName).getPropertyValues().get("proxyTargetClass") : null;
        String kind = scopedProxyDefinition ? Boolean.TRUE.equals(targetClassSetting) ? "CGLIB" : "JDK"
                : AopUtils.isJdkDynamicProxy(singleton) ? "JDK"
                : AopUtils.isCglibProxy(singleton) ? "CGLIB" : "UNKNOWN";
        TreeSet<String> interfaces = new TreeSet<>();
        if (singleton instanceof Advised advised) {
            Arrays.stream(advised.getProxiedInterfaces()).map(Class::getName).forEach(interfaces::add);
        } else if (AopUtils.isJdkDynamicProxy(singleton)) {
            Arrays.stream(singleton.getClass().getInterfaces()).map(Class::getName).forEach(interfaces::add);
        } else if (scopedProxyDefinition && targetType != null) {
            Arrays.stream(targetType.getInterfaces()).map(Class::getName).forEach(interfaces::add);
        }
        String subjectKey = idGenerator.structuralKey("framework-proxy-exposure", serviceId,
                owner.ownerKey(), beanName, role);
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.PROXY_EXPOSURE);
        attributes.put(MapInBootConstants.FactAttribute.SITE_KEY, subjectKey);
        attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, owner.confidence());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, owner.ownerKey());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME, beanName);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE, role);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.PROXY_KIND, kind);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.PROXY_TARGET_TYPE,
                className(targetType) == null ? "UNKNOWN" : targetType.getName());
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.ADVICE_EXECUTION, "NOT_OBSERVED");
        if (scoped) {
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.PROXY_TARGET_BEAN_NAME, scopedTargetName);
        }
        addValues(attributes, MapInBootConstants.FrameworkObjectAttribute.PROXY_INTERFACE_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.PROXY_INTERFACE_PREFIX, List.copyOf(interfaces));
        String evidenceId = evidenceId(serviceId, subjectKey);
        facts.add(new Fact(idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, subjectKey),
                MapInBootConstants.FactType.FRAMEWORK_OBJECT, subjectKey, attributes, List.of(evidenceId)));
        evidence.add(new Evidence(evidenceId, EvidenceSource.SPRING_METADATA,
                owner.contextId() + ":" + beanName,
                scopedProxyDefinition ? "Scope Proxy BeanDefinition 메타데이터" : "기존 Singleton Proxy 노출 메타데이터"));
    }

    private Method factoryMethod(BeanDefinition definition, ConfigurableListableBeanFactory beanFactory) {
        if (definition == null || definition.getFactoryMethodName() == null) {
            return null;
        }
        if (definition instanceof RootBeanDefinition rootDefinition
                && rootDefinition.getResolvedFactoryMethod() != null) {
            return rootDefinition.getResolvedFactoryMethod();
        }
        Class<?> ownerType = null;
        if (definition.getFactoryBeanName() != null) {
            ownerType = safeType(beanFactory, definition.getFactoryBeanName(), null, "");
        } else if (definition.getBeanClassName() != null) {
            try {
                ownerType = ClassUtils.forName(definition.getBeanClassName(), beanFactory.getBeanClassLoader());
            } catch (ClassNotFoundException | LinkageError exception) {
                return null;
            }
        }
        if (ownerType == null) {
            return null;
        }
        ownerType = ClassUtils.getUserClass(ownerType);
        List<Method> matches = new ArrayList<>();
        for (Class<?> current = ownerType; current != null && current != Object.class; current = current.getSuperclass()) {
            Arrays.stream(current.getDeclaredMethods()).filter(method -> method.getName().equals(definition.getFactoryMethodName()))
                    .forEach(matches::add);
        }
        matches.sort(Comparator.comparing(this::methodSignature));
        return matches.size() == 1 ? matches.get(0) : null;
    }

    private Class<?> factoryType(
            ConfigurableListableBeanFactory beanFactory,
            BeanDefinition definition,
            Object singleton,
            Method factoryMethod) {
        if (singleton instanceof FactoryBean<?>) {
            return AopUtils.getTargetClass(singleton);
        }
        if (factoryMethod != null && FactoryBean.class.isAssignableFrom(factoryMethod.getReturnType())) {
            return factoryMethod.getReturnType();
        }
        String className = definition == null ? null : definition.getBeanClassName();
        if (className != null) {
            try {
                Class<?> type = ClassUtils.forName(className, beanFactory.getBeanClassLoader());
                if (FactoryBean.class.isAssignableFrom(type)) {
                    return type;
                }
            } catch (ClassNotFoundException | LinkageError exception) {
                // 타입 확인 실패는 등록 Fact의 UNKNOWN 타입으로 보존
            }
        }
        return null;
    }

    private Class<?> safeType(
            ConfigurableListableBeanFactory beanFactory,
            String beanName,
            List<AdapterDiagnostic> diagnostics,
            String contextId) {
        try {
            return beanFactory.getType(beanName, false);
        } catch (RuntimeException | LinkageError exception) {
            if (diagnostics != null) {
                diagnostics.add(diagnostic(ErrorCode.INVALID_STATE, "Bean 타입 확인 불확실: " + contextId + ":" + beanName));
            }
            return null;
        }
    }

    private Class<?> productType(Class<?> factoryType) {
        Class<?> genericType = ResolvableType.forClass(factoryType).as(FactoryBean.class).getGeneric(0).resolve();
        return genericType == Object.class ? null : genericType;
    }

    private String scope(BeanDefinition definition, Object singleton) {
        if (definition == null) {
            return singleton == null ? "UNKNOWN" : "singleton";
        }
        String scope = definition.getScope();
        if (scope != null && !scope.isBlank()) {
            return scope;
        }
        return definition.isSingleton() ? "singleton" : "UNKNOWN";
    }

    private String scopeSource(BeanDefinition definition, boolean instantiated) {
        if (definition == null) return instantiated ? "MANUAL_SINGLETON" : "UNKNOWN";
        String declaredScope = definition.getScope();
        if (declaredScope != null && !declaredScope.isBlank()) return "EXPLICIT_SCOPE";
        return "UNKNOWN".equals(scope(definition, null)) ? "DEFAULT_SCOPE_UNKNOWN" : "DEFAULT_SCOPE";
    }

    private String scopeManagement(String scope, String source) {
        if ("MANUAL_SINGLETON".equals(source)) return "MANUAL_REGISTRATION_PER_CONTEXT";
        if ("UNKNOWN".equals(source) || "DEFAULT_SCOPE_UNKNOWN".equals(source)
                || "FACTORY_PRODUCT_UNKNOWN".equals(source)) return "UNKNOWN";
        return switch (scope) {
            case "singleton" -> "CONTAINER_MANAGED_PER_CONTEXT";
            case "prototype" -> "PER_LOOKUP_PROTOTYPE_DESTRUCTION_NOT_AUTOMATIC";
            case "request", "session", "application" -> "CONTAINER_MANAGED_SCOPE";
            default -> "CUSTOM_SCOPE_LIFETIME_UNKNOWN";
        };
    }

    private void addLifecycleDeclarations(String serviceId, Owner owner, String beanName, String role,
                                          String beanSubjectKey, BeanDefinition definition, Method factoryMethod,
                                          Class<?> inspectType, String constructorMemberDescriptor,
                                          List<Fact> facts, List<Evidence> evidence) {
        Map<String, LifecycleDraft> declarations = new TreeMap<>();
        String scope = scope(definition, null);
        if (factoryMethod != null) {
            addLifecycleCandidate(declarations, "CREATION", "FACTORY_METHOD", factoryMethod.getName(),
                    methodDescriptor(factoryMethod), "BEAN_DEFINITION_FACTORY_METHOD");
        } else if (inspectType != null) {
            addLifecycleCandidate(declarations, "CREATION", "CONSTRUCTOR", "<init>", constructorMemberDescriptor,
                    "BEAN_DEFINITION_CONSTRUCTOR");
        }

        Class<?> lifecycleType = inspectType == null ? null : ClassUtils.getUserClass(inspectType);
        if (lifecycleType != null) {
            for (Method method : lifecycleMethods(lifecycleType)) {
                if (method.isAnnotationPresent(jakarta.annotation.PostConstruct.class)) {
                    addLifecycleCandidate(declarations, "INITIALIZATION", "POST_CONSTRUCT", method.getName(),
                            methodDescriptor(method), "JAKARTA_POST_CONSTRUCT");
                }
                if (method.isAnnotationPresent(jakarta.annotation.PreDestroy.class)) {
                    addLifecycleCandidate(declarations, "DESTRUCTION", "PRE_DESTROY", method.getName(),
                            methodDescriptor(method), "JAKARTA_PRE_DESTROY");
                }
            }
            if (InitializingBean.class.isAssignableFrom(lifecycleType)) {
                addLifecycleCandidate(declarations, "INITIALIZATION", "AFTER_PROPERTIES_SET", "afterPropertiesSet",
                        "()V", "SPRING_INITIALIZING_BEAN");
            }
            if (DisposableBean.class.isAssignableFrom(lifecycleType)) {
                addLifecycleCandidate(declarations, "DESTRUCTION", "DISPOSABLE_BEAN_DESTROY", "destroy",
                        "()V", "SPRING_DISPOSABLE_BEAN");
            }
        }

        if (definition instanceof AbstractBeanDefinition abstractDefinition) {
            String initMethod = abstractDefinition.getInitMethodName();
            if (initMethod != null && !initMethod.isBlank()) {
                Method method = lifecycleMethod(lifecycleType, initMethod);
                addLifecycleCandidate(declarations, "INITIALIZATION", "INIT_METHOD", initMethod,
                        method == null ? "UNKNOWN" : methodDescriptor(method), "BEAN_DEFINITION_INIT_METHOD");
            }

            String destroyMethod = abstractDefinition.getDestroyMethodName();
            if (AbstractBeanDefinition.INFER_METHOD.equals(destroyMethod)) {
                Method method = inferredDestroyMethod(lifecycleType);
                if (method != null) {
                    addLifecycleCandidate(declarations, "DESTRUCTION", "DESTROY_METHOD", method.getName(),
                            methodDescriptor(method), "BEAN_DEFINITION_INFERRED_DESTROY_METHOD");
                }
            } else if (destroyMethod != null && !destroyMethod.isBlank()) {
                Method method = lifecycleMethod(lifecycleType, destroyMethod);
                addLifecycleCandidate(declarations, "DESTRUCTION", "DESTROY_METHOD", destroyMethod,
                        method == null ? "UNKNOWN" : methodDescriptor(method),
                        "BEAN_DEFINITION_EXPLICIT_DESTROY_METHOD");
            }
        }

        for (LifecycleDraft declaration : declarations.values()) {
            String subjectKey = idGenerator.structuralKey("spring-lifecycle-declaration", serviceId,
                    owner.ownerKey(), beanName, role, declaration.kind(), declaration.callbackKind(),
                    declaration.memberName(), declaration.memberDescriptor());
            Map<String, String> attributes = new TreeMap<>();
            attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                    MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND, "SPRING_BEAN_LIFECYCLE");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, owner.contextId());
            attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, owner.confidence());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY, beanSubjectKey);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME, beanName);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE, role);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_KIND, declaration.kind());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.CALLBACK_KIND, declaration.callbackKind());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_NAME, declaration.memberName());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.MEMBER_DESCRIPTOR,
                    declaration.memberDescriptor());
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.SCOPE_DOMAIN, "SPRING");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.SCOPE, scope);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARATION_SOURCE,
                    String.join(",", declaration.sources()));
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.MANAGEMENT_CONDITION,
                    lifecycleManagement(declaration.kind(), scope));
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.EXECUTION_STATUS, "NOT_OBSERVED");

            List<String> evidenceIds = new ArrayList<>();
            for (String source : declaration.sources()) {
                String evidenceId = idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT,
                        idGenerator.structuralKey("spring-lifecycle-evidence", subjectKey, source));
                evidenceIds.add(evidenceId);
                EvidenceSource evidenceSource = source.startsWith("BEAN_DEFINITION_")
                        ? EvidenceSource.SPRING_METADATA : EvidenceSource.DECLARATION;
                evidence.add(new Evidence(evidenceId, evidenceSource,
                        owner.contextId() + ":" + beanName + "#" + declaration.memberName(),
                        "Spring 생명주기 선언 메타데이터"));
            }
            facts.add(new Fact(idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, subjectKey),
                    MapInBootConstants.FactType.FRAMEWORK_OBJECT, subjectKey, attributes, evidenceIds));
        }
    }

    private String constructorDescriptor(String beanSubjectKey, Class<?> type, List<Fact> facts) {
        TreeSet<String> injectedConstructors = new TreeSet<>();
        for (Fact fact : facts) {
            if (!MapInBootConstants.FrameworkObjectKind.INJECTION_SITE.equals(fact.attributes().get(
                    MapInBootConstants.FactAttribute.OBJECT_KIND))
                    || !beanSubjectKey.equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY))
                    || !"CONSTRUCTOR_PARAMETER".equals(fact.attributes().get(
                            MapInBootConstants.FrameworkObjectAttribute.SITE_KIND))) continue;
            injectedConstructors.add(fact.attributes().get(
                    MapInBootConstants.FrameworkObjectAttribute.MEMBER_DESCRIPTOR));
        }
        if (injectedConstructors.size() == 1) return injectedConstructors.first();
        Constructor<?>[] constructors = type.getDeclaredConstructors();
        if (constructors.length == 1) return constructorDescriptor(constructors[0]);
        return "UNKNOWN";
    }

    private String constructorDescriptor(Constructor<?> constructor) {
        return MethodType.methodType(void.class, constructor.getParameterTypes()).descriptorString();
    }

    private List<Method> lifecycleMethods(Class<?> type) {
        TreeMap<String, Method> methods = new TreeMap<>();
        for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            for (Method method : current.getDeclaredMethods()) {
                methods.putIfAbsent(methodSignature(method), method);
            }
        }
        return List.copyOf(methods.values());
    }

    private Method lifecycleMethod(Class<?> type, String name) {
        if (type == null) return null;
        return lifecycleMethods(type).stream().filter(method -> method.getName().equals(name)
                && method.getParameterCount() == 0).findFirst().orElse(null);
    }

    private Method inferredDestroyMethod(Class<?> type) {
        Method close = lifecycleMethod(type, "close");
        return close == null ? lifecycleMethod(type, "shutdown") : close;
    }

    private String methodDescriptor(Method method) {
        return MethodType.methodType(method.getReturnType(), method.getParameterTypes()).descriptorString();
    }

    private void addLifecycleCandidate(Map<String, LifecycleDraft> declarations, String kind, String callbackKind,
                                       String memberName, String memberDescriptor, String source) {
        String key = kind + "|" + callbackKind + "|" + memberName + "|" + memberDescriptor;
        LifecycleDraft draft = declarations.computeIfAbsent(key,
                ignored -> new LifecycleDraft(kind, callbackKind, memberName, memberDescriptor));
        draft.sources().add(source);
    }

    private static final class LifecycleDraft {
        private final String kind;
        private final String callbackKind;
        private final String memberName;
        private final String memberDescriptor;
        private final TreeSet<String> sources = new TreeSet<>();

        private LifecycleDraft(String kind, String callbackKind, String memberName, String memberDescriptor) {
            this.kind = kind;
            this.callbackKind = callbackKind;
            this.memberName = memberName;
            this.memberDescriptor = memberDescriptor;
        }

        private String kind() { return kind; }
        private String callbackKind() { return callbackKind; }
        private String memberName() { return memberName; }
        private String memberDescriptor() { return memberDescriptor; }
        private TreeSet<String> sources() { return sources; }
    }

    private String lifecycleManagement(String kind, String scope) {
        if (!"DESTRUCTION".equals(kind)) return "DECLARED_NOT_OBSERVED";
        return switch (scope) {
            case "singleton" -> "CONTEXT_DESTRUCTION_CONDITION";
            case "prototype" -> "NOT_AUTOMATIC_FOR_PROTOTYPE";
            case "request", "session", "application" -> "SCOPE_END_CONDITION";
            default -> "CUSTOM_SCOPE_MANAGEMENT_UNKNOWN";
        };
    }

    private List<String> aliases(ConfigurableListableBeanFactory beanFactory, String name) {
        try {
            return Arrays.stream(beanFactory.getAliases(name)).filter(alias -> !alias.equals(name)).sorted().toList();
        } catch (RuntimeException exception) {
            return List.of();
        }
    }

    private List<String> safeDependencies(
            ConfigurableListableBeanFactory beanFactory,
            String beanName,
            Set<String> knownRegistrationNames,
            List<AdapterDiagnostic> diagnostics,
            String contextId) {
        try {
            return Arrays.stream(beanFactory.getDependenciesForBean(beanName))
                    .filter(knownRegistrationNames::contains).sorted().toList();
        } catch (RuntimeException exception) {
            diagnostics.add(diagnostic(ErrorCode.INVALID_STATE, "Bean dependency 기록 조회 실패: " + contextId + ":" + beanName));
            return List.of();
        }
    }

    private Set<String> knownRegistrationNames(
            MvcContextInventory.Inventory inventory,
            List<AdapterDiagnostic> diagnostics) {
        TreeSet<String> names = new TreeSet<>();
        for (ApplicationContext context : inventory.contexts()) {
            if (!(context instanceof ConfigurableApplicationContext configurable)) {
                continue;
            }
            try {
                ConfigurableListableBeanFactory beanFactory = configurable.getBeanFactory();
                Set<String> local = new TreeSet<>(Arrays.asList(beanFactory.getBeanDefinitionNames()));
                local.addAll(Arrays.asList(beanFactory.getSingletonNames()));
                for (String name : local) {
                    names.add(name);
                    names.addAll(Arrays.asList(beanFactory.getAliases(name)));
                }
            } catch (RuntimeException exception) {
                diagnostics.add(diagnostic(ErrorCode.INVALID_STATE,
                        "Bean 등록명 집합 일부 확인 실패: " + RuntimeData.contextScope(context)));
            }
        }
        return names;
    }

    private String infrastructureKind(BeanDefinition definition, Class<?> exposedType, Class<?> factoryType,
                                      Method factoryMethod) {
        if (definition != null && definition.getRole() == BeanDefinition.ROLE_INFRASTRUCTURE) {
            return "FRAMEWORK";
        }
        if (factoryMethod != null) {
            String sourceClass = factoryMethod.getDeclaringClass().getName();
            if (sourceClass.startsWith("com.mapinboot.starter.autoconfigure.")
                    || sourceClass.startsWith("com.mapinboot.starter.bootstrap.")
                    || sourceClass.startsWith("com.mapinboot.starter.collector.")
                    || sourceClass.startsWith("com.mapinboot.starter.snapshot.")
                    || sourceClass.startsWith("com.mapinboot.starter.web.")
                    || sourceClass.startsWith("com.mapinboot.security.")
                    || sourceClass.startsWith("com.mapinboot.core.")) return "SDK";
            return sourceClass.startsWith("org.springframework.") ? "FRAMEWORK" : "APPLICATION";
        }
        String className = definition == null ? className(exposedType == null ? factoryType : exposedType)
                : definition.getBeanClassName();
        if (className == null) className = className(exposedType == null ? factoryType : exposedType);
        if (className == null) {
            return "UNKNOWN";
        }
        if (className.startsWith("com.mapinboot.starter.autoconfigure.")
                || className.startsWith("com.mapinboot.starter.bootstrap.")
                || className.startsWith("com.mapinboot.starter.collector.")
                || className.startsWith("com.mapinboot.starter.snapshot.")
                || className.startsWith("com.mapinboot.starter.web.")
                || className.startsWith("com.mapinboot.security.")
                || className.startsWith("com.mapinboot.core.")) {
            return "SDK";
        }
        if (className.startsWith("org.springframework.")) return "FRAMEWORK";
        if (className.startsWith("java.") || className.startsWith("jakarta.")) {
            return "PLATFORM";
        }
        return "APPLICATION";
    }

    private boolean isFrameworkRegistration(
            String beanName, BeanDefinition definition, ConfigurableListableBeanFactory beanFactory) {
        if (beanName.startsWith("org.springframework.")) {
            return true;
        }
        String className = definition.getBeanClassName();
        if (frameworkType(className)) {
            return true;
        }
        String factoryBeanName = definition.getFactoryBeanName();
        if (factoryBeanName == null) {
            return false;
        }
        Object factorySingleton = beanFactory.getSingleton(factoryBeanName);
        if (factorySingleton != null && frameworkType(AopUtils.getTargetClass(factorySingleton).getName())) {
            return true;
        }
        Class<?> factoryType = safeType(beanFactory, factoryBeanName, null, "");
        return factoryType != null && frameworkType(ClassUtils.getUserClass(factoryType).getName());
    }

    private boolean frameworkType(String className) {
        return className != null && (className.startsWith("org.springframework.")
                || className.startsWith("org.apache."));
    }

    private void addTypes(Map<String, String> attributes, Class<?> targetType) {
        TreeSet<String> names = new TreeSet<>();
        collectTypes(targetType, names);
        addValues(attributes, MapInBootConstants.FrameworkObjectAttribute.TYPE_COUNT,
                MapInBootConstants.FrameworkObjectAttribute.TYPE_PREFIX, List.copyOf(names));
    }

    private void collectTypes(Class<?> type, Set<String> names) {
        if (type == null || type == Object.class || !names.add(type.getName())) {
            return;
        }
        for (Class<?> implemented : type.getInterfaces()) {
            collectTypes(implemented, names);
        }
        collectTypes(type.getSuperclass(), names);
    }

    private void addValues(Map<String, String> attributes, String countKey, String prefix, List<String> values) {
        attributes.put(countKey, Integer.toString(values.size()));
        for (int index = 0; index < values.size(); index++) {
            attributes.put(prefix + index, values.get(index));
        }
    }

    private TypeResolution dependencyType(Type genericType) {
        ResolvableType resolved = ResolvableType.forType(genericType);
        Class<?> raw = resolved.resolve();
        boolean optional = raw != null && raw.getName().equals("java.util.Optional");
        boolean deferred = raw != null && (raw.getName().equals("org.springframework.beans.factory.ObjectProvider")
                || raw.getName().equals("org.springframework.beans.factory.ObjectFactory")
                || raw.getName().equals("jakarta.inject.Provider"));
        boolean aggregate = raw != null && (Collection.class.isAssignableFrom(raw) || raw.isArray());
        Class<?> target = (optional || deferred || aggregate) ? resolved.getGeneric(0).resolve()
                : raw != null && raw.isArray() ? raw.getComponentType() : raw;
        if (raw != null && raw.isArray()) {
            target = raw.getComponentType();
        }
        return new TypeResolution(target, optional, deferred);
    }

    private boolean isInjectionAnnotated(java.lang.reflect.AnnotatedElement element) {
        return Arrays.stream(element.getAnnotations()).anyMatch(annotation -> {
            String name = annotation.annotationType().getName();
            return AUTOWIRED.equals(name) || INJECT.equals(name) || RESOURCE.equals(name);
        });
    }

    private boolean required(Annotation[] annotations) {
        return Arrays.stream(annotations).filter(annotation -> annotation.annotationType().getName().equals(AUTOWIRED))
                .findFirst().map(annotation -> {
                    try {
                        return (boolean) annotation.annotationType().getMethod("required").invoke(annotation);
                    } catch (ReflectiveOperationException exception) {
                        return true;
                    }
                }).orElse(true);
    }

    private List<String> qualifiers(Annotation[] annotations) {
        TreeSet<String> values = new TreeSet<>();
        for (Annotation annotation : annotations) {
            String name = annotation.annotationType().getName();
            if (!QUALIFIER.equals(name) && !NAMED.equals(name)) {
                continue;
            }
            try {
                Object value = annotation.annotationType().getMethod("value").invoke(annotation);
                if (value instanceof String text && !text.isBlank()) {
                    values.add(text);
                }
            } catch (ReflectiveOperationException exception) {
                // 선택 의미가 불명확한 Qualifier 값을 확정 근거로 사용하지 않음
            }
        }
        return List.copyOf(values);
    }

    private String siteFingerprint(Class<?> declaringClass, String member, String descriptor, Type genericType, int index) {
        return declaringClass.getName() + "|" + member + "|" + descriptor + "|"
                + genericType.getTypeName() + "|" + index;
    }

    private String siteDescriptor(InjectionSite site) {
        return site.memberDescriptor();
    }

    private String methodSignature(Method method) {
        return method.getDeclaringClass().getName() + "#" + method.getName()
                + MethodType.methodType(method.getReturnType(), method.getParameterTypes()).descriptorString();
    }

    private String constructorSignature(Constructor<?> constructor) {
        return constructor.getDeclaringClass().getName()
                + MethodType.methodType(void.class, constructor.getParameterTypes()).descriptorString();
    }

    private String registrationKey(String serviceId, String ownerKey, String beanName, String role) {
        return idGenerator.structuralKey("framework-bean-registration", serviceId, ownerKey, beanName, role);
    }

    private void addFact(
            String serviceId,
            String subjectKey,
            String objectKind,
            Map<String, String> attributes,
            String location,
            String summary,
            List<Fact> facts,
            List<Evidence> evidence) {
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND, objectKind);
        String evidenceId = evidenceId(serviceId, subjectKey);
        facts.add(new Fact(idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, subjectKey),
                MapInBootConstants.FactType.FRAMEWORK_OBJECT, subjectKey, attributes, List.of(evidenceId)));
        evidence.add(new Evidence(evidenceId, EvidenceSource.SPRING_METADATA, location, summary));
    }

    private String evidenceId(String serviceId, String subjectKey) {
        return idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT,
                idGenerator.structuralKey("framework-bean-evidence", subjectKey));
    }

    private AdapterDiagnostic diagnostic(ErrorCode errorCode, String summary) {
        return new AdapterDiagnostic(id(), errorCode, summary);
    }

    private String className(Class<?> type) {
        return type == null ? null : type.getName();
    }

    private String value(String candidate, String fallback) {
        return candidate == null || candidate.isBlank() ? fallback : candidate;
    }

    private record Owner(ApplicationContext context, String contextId, String ownerKey, String confidence,
                         List<String> parentOwnerKeys, Set<String> ambiguousNames) {
    }

    private record InjectionSite(String kind, Class<?> declaringClass, String memberName,
                                 Type genericType, String memberDescriptor, int parameterIndex, boolean required,
                                 List<String> qualifiers) {
    }

    private record TypeResolution(Class<?> targetType, boolean optional, boolean deferred) {
    }
}
