package com.mapinboot.starter.collector;

import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.HandlerSignature;

import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.graph.StableIdGenerator;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.CoverageState;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.RuntimeComponent;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.RuntimeCoverage;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.RuntimeEvidence;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.RuntimeRelationship;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureAssembler;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureCollector;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureContribution;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.handler.MappedInterceptor;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerAdapter;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.http.converter.HttpMessageConverter;

// DispatcherServlet에 실제 연결된 MVC 등록·Handler 구성 수집
public class MvcRuntimeArchitectureCollector implements RuntimeArchitectureCollector {
    private final ApplicationContext applicationContext;
    private final StableIdGenerator graphIdGenerator = new StableIdGenerator();

    public MvcRuntimeArchitectureCollector(ApplicationContext applicationContext) {
        this.applicationContext = applicationContext;
    }

    @Override
    public String id() { return "starter-mvc-architecture"; }

    @Override
    public RuntimeArchitectureContribution collect(String serviceId, CollectionReport collectionReport) {
        MvcContextInventory.Inventory inventory = MvcContextInventory.find(applicationContext);
        List<RuntimeComponent> components = new ArrayList<>();
        List<RuntimeRelationship> relationships = new ArrayList<>();
        List<RuntimeCoverage> coverage = new ArrayList<>();
        List<RuntimeEvidence> evidence = new ArrayList<>();
        List<Fact> facts = collectionReport == null ? List.of() : collectionReport.facts();
        Map<String, Map<String, List<String>>> endpointNodesByMapping = new TreeMap<>();
        for (Fact fact : facts) {
            if (!MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type())) continue;
            String mappingName = fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER_MAPPING);
            String handler = fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
            if (mappingName == null || handler == null) continue;
            String nodeId = graphIdGenerator.generate(serviceId, NodeType.ENDPOINT, fact.subjectKey());
            endpointNodesByMapping.computeIfAbsent(mappingName, ignored -> new TreeMap<>())
                    .computeIfAbsent(handler, ignored -> new ArrayList<>()).add(nodeId);
        }
        endpointNodesByMapping.values().forEach(byHandler -> byHandler.values()
                .forEach(nodeIds -> nodeIds.sort(String::compareTo)));
        List<OwnedBean<RequestMappingHandlerMapping>> mappings = singletonBeans(RequestMappingHandlerMapping.class, inventory);
        List<OwnedBean<RequestMappingHandlerAdapter>> adapters = singletonBeans(RequestMappingHandlerAdapter.class, inventory);
        List<OwnedBean<MappedInterceptor>> interceptors = singletonBeans(MappedInterceptor.class, inventory);
        // 이미 생성된 MVC Singleton만 조회해 수집 중 Host Bean 초기화를 유발하지 않음
        boolean partial = !inventory.complete();

        for (OwnedBean<RequestMappingHandlerMapping> entry : mappings) {
            try {
                RequestMappingHandlerMapping mapping = entry.bean();
                String contextId = MvcContextInventory.contextScope(inventory, entry.owner());
                String mappingName = entry.mappingName();
                String beanName = beanName(mappingName);
                String applicationId = applicationContextId(serviceId, contextId, entry.owner());
                String mappingId = RuntimeArchitectureAssembler.stableId(serviceId, "HANDLER_MAPPING", contextId, entry.key(), mapping.getClass().getName());
                addEvidence(evidence, mappingId, beanName, "실제 HandlerMapping Bean 구성");
                Map<String, String> attributes = Map.of("registeredHandlerCount", Integer.toString(mapping.getHandlerMethods().size()));
                components.add(new RuntimeComponent(mappingId, "HANDLER_MAPPING", mapping.getClass().getName(),
                        beanName, contextId, applicationId, attributes, List.of(), List.of(mappingId)));
                relationships.add(RuntimeData.relationship(serviceId, contextId, applicationId, mappingId, "CONTAINS"));
                List<Map.Entry<RequestMappingInfo, HandlerMethod>> methods = new ArrayList<>(mapping.getHandlerMethods().entrySet());
                methods.sort(Comparator.comparing(item -> item.getKey().toString() + "|" + handlerKey(item.getValue())));
                // Endpoint Graph 연결은 Mapping Bean과 Handler 서명이 모두 같은 원본 Fact만 허용
                for (Map.Entry<RequestMappingInfo, HandlerMethod> item : methods) {
                    String handler = handlerKey(item.getValue());
                    List<String> graphNodeIds = endpointNodesByMapping.getOrDefault(mappingName, Map.of())
                            .getOrDefault(handler, List.of());
                    String methodId = RuntimeArchitectureAssembler.stableId(serviceId, "HANDLER_METHOD", contextId, entry.key(),
                            item.getKey().toString() + "|" + handler);
                    Map<String, String> methodAttributes = new TreeMap<>();
                    methodAttributes.put("mapping", item.getKey().toString());
                    methodAttributes.put(MapInBootConstants.FactAttribute.HANDLER, handler);
                    addEvidence(evidence, methodId, beanName, "실제 HandlerMethod 등록");
                    components.add(new RuntimeComponent(methodId, "HANDLER_METHOD",
                            item.getValue().getMethod().getDeclaringClass().getName(), entry.key(),
                            contextId, mappingId, methodAttributes, graphNodeIds, List.of(methodId)));
                    relationships.add(RuntimeData.relationship(serviceId, contextId, mappingId, methodId, "REGISTERS"));
                }
            } catch (RuntimeException exception) {
                partial = true;
            }
        }

        for (OwnedBean<RequestMappingHandlerAdapter> entry : adapters) {
            try {
                RequestMappingHandlerAdapter adapter = entry.bean();
                String contextId = MvcContextInventory.contextScope(inventory, entry.owner());
                String beanName = beanName(entry.key());
                String applicationId = applicationContextId(serviceId, contextId, entry.owner());
                String adapterId = RuntimeArchitectureAssembler.stableId(serviceId, "HANDLER_ADAPTER", contextId, entry.key(), adapter.getClass().getName());
                addEvidence(evidence, adapterId, beanName, "실제 HandlerAdapter Bean 구성");
                components.add(new RuntimeComponent(adapterId, "HANDLER_ADAPTER", adapter.getClass().getName(),
                        beanName, contextId, applicationId, Map.of(), List.of(), List.of(adapterId)));
                relationships.add(RuntimeData.relationship(serviceId, contextId, applicationId, adapterId, "CONTAINS"));
                List<HandlerMethodArgumentResolver> resolvers = adapter.getArgumentResolvers() == null
                        ? List.of() : adapter.getArgumentResolvers();
                for (int index = 0; index < resolvers.size(); index++) {
                    HandlerMethodArgumentResolver resolver = resolvers.get(index);
                    String resolverClass = resolver.getClass().getName();
                    String resolverId = RuntimeArchitectureAssembler.stableId(serviceId, "ARGUMENT_RESOLVER", contextId, entry.key(),
                            index + "|" + resolverClass);
                    addEvidence(evidence, resolverId, entry.key(), "실제 ArgumentResolver 등록 순서");
                    components.add(new RuntimeComponent(resolverId, "ARGUMENT_RESOLVER", resolverClass, null,
                            contextId, adapterId, Map.of("registrationOrder", Integer.toString(index + 1)),
                            List.of(), List.of(resolverId)));
                    relationships.add(RuntimeData.relationship(serviceId, contextId, adapterId, resolverId, "CONFIGURES"));
                }
                List<HttpMessageConverter<?>> converters = adapter.getMessageConverters();
                for (int index = 0; index < converters.size(); index++) {
                    HttpMessageConverter<?> converter = converters.get(index);
                    String converterClass = converter.getClass().getName();
                    String converterId = RuntimeArchitectureAssembler.stableId(serviceId, "MESSAGE_CONVERTER", contextId, entry.key(),
                            index + "|" + converterClass);
                    addEvidence(evidence, converterId, entry.key(), "실제 MessageConverter 등록 순서");
                    components.add(new RuntimeComponent(converterId, "MESSAGE_CONVERTER", converterClass, null,
                            contextId, adapterId, Map.of("registrationOrder", Integer.toString(index + 1)),
                            List.of(), List.of(converterId)));
                    relationships.add(RuntimeData.relationship(serviceId, contextId, adapterId, converterId, "CONFIGURES"));
                }
            } catch (RuntimeException exception) {
                partial = true;
            }
        }

        for (OwnedBean<MappedInterceptor> entry : interceptors) {
            try {
                MappedInterceptor interceptor = entry.bean();
                String contextId = MvcContextInventory.contextScope(inventory, entry.owner());
                String beanName = beanName(entry.key());
                String applicationId = applicationContextId(serviceId, contextId, entry.owner());
                Object interceptorObject = interceptor.getInterceptor();
                String interceptorClass = interceptorObject == null ? "UNKNOWN" : interceptorObject.getClass().getName();
                String interceptorId = RuntimeArchitectureAssembler.stableId(serviceId, "MVC_INTERCEPTOR", contextId, entry.key(), interceptorClass);
                Map<String, String> attributes = new TreeMap<>();
                String[] patterns = interceptor.getIncludePathPatterns();
                if (patterns != null && patterns.length > 0) {
                    attributes.put("pathPatterns", java.util.Arrays.stream(patterns).sorted()
                            .collect(java.util.stream.Collectors.joining(",")));
                }
                String[] excludedPatterns = interceptor.getExcludePathPatterns();
                if (excludedPatterns != null && excludedPatterns.length > 0) {
                    attributes.put("excludedPathPatterns", java.util.Arrays.stream(excludedPatterns).sorted()
                            .collect(java.util.stream.Collectors.joining(",")));
                }
                addEvidence(evidence, interceptorId, beanName, "실제 MappedInterceptor 등록");
                components.add(new RuntimeComponent(interceptorId, "MVC_INTERCEPTOR", interceptorClass,
                        beanName, contextId, applicationId, attributes, List.of(), List.of(interceptorId)));
                relationships.add(RuntimeData.relationship(serviceId, contextId, applicationId, interceptorId, "CONTAINS"));
            } catch (RuntimeException exception) {
                partial = true;
            }
        }

        for (ApplicationContext context : inventory.contexts()) {
            String contextId = MvcContextInventory.contextScope(inventory, context);
            boolean hasMappings = mappings.stream().anyMatch(bean -> bean.owner() == context);
            boolean hasAdapters = adapters.stream().anyMatch(bean -> bean.owner() == context);
            CoverageState state = !hasMappings && !hasAdapters
                    ? CoverageState.ABSENT : partial ? CoverageState.PARTIAL : CoverageState.PRESENT;
            coverage.add(new RuntimeCoverage(id(), "MVC", contextId, state,
                    state == CoverageState.ABSENT ? "MVC_CONFIGURATION_ABSENT"
                            : state == CoverageState.PARTIAL ? "MVC_CONFIGURATION_PARTIAL" : "MVC_CONFIGURATION_OBSERVED",
                    List.of()));
        }
        return new RuntimeArchitectureContribution(null, components, relationships, coverage, evidence);
    }

    private <T> List<OwnedBean<T>> singletonBeans(Class<T> type, MvcContextInventory.Inventory inventory) {
        Map<String, OwnedBean<T>> result = new TreeMap<>();
        IdentityHashMap<Object, Boolean> seen = new IdentityHashMap<>();
        for (ApplicationContext context : inventory.contexts()) {
            if (!(context instanceof ConfigurableApplicationContext configurable)) continue;
            ConfigurableListableBeanFactory beanFactory = configurable.getBeanFactory();
            for (String name : beanFactory.getBeanNamesForType(type, false, false)) {
                if (!beanFactory.containsSingleton(name)) continue;
                Object bean = beanFactory.getSingleton(name);
                if (type.isInstance(bean) && seen.put(bean, Boolean.TRUE) == null) {
                    String contextScope = MvcContextInventory.contextScope(inventory, context);
                    String key = contextScope + ":" + name;
                    String mappingName = MvcContextInventory.mappingName(inventory, applicationContext, context, name);
                    result.put(key, new OwnedBean<>(context, name, type.cast(bean), key, mappingName));
                }
            }
        }
        return List.copyOf(result.values());
    }

    private record OwnedBean<T>(ApplicationContext owner, String name, T bean, String key, String mappingName) {
    }

    private String handlerKey(HandlerMethod handlerMethod) {
        if (handlerMethod == null || handlerMethod.getBeanType() == null || handlerMethod.getMethod() == null) return "UNKNOWN";
        Method method = handlerMethod.getMethod();
        return HandlerSignature.format(handlerMethod.getBeanType().getName(), method.getName(),
                java.util.Arrays.stream(method.getParameterTypes()).map(Class::getName).toList());
    }

    private String applicationContextId(String serviceId, String contextId, ApplicationContext context) {
        String contextClass = context.getClass().getName();
        return RuntimeArchitectureAssembler.stableId(serviceId, "APPLICATION_CONTEXT", contextId, contextClass, contextClass);
    }

    private String beanName(String qualifiedName) {
        int separator = qualifiedName.lastIndexOf(':');
        return separator < 0 ? qualifiedName : qualifiedName.substring(separator + 1);
    }

    private void addEvidence(List<RuntimeEvidence> evidence, String id, String location, String summary) {
        evidence.add(new RuntimeEvidence(id, "RUNTIME", location, summary));
    }
}
