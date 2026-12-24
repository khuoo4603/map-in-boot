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
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletContextAttributeListener;
import jakarta.servlet.ServletContextListener;
import jakarta.servlet.ServletRequestAttributeListener;
import jakarta.servlet.ServletRequestListener;
import jakarta.servlet.http.HttpSessionAttributeListener;
import jakarta.servlet.http.HttpSessionIdListener;
import jakarta.servlet.http.HttpSessionListener;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.springframework.aop.support.AopUtils;
import org.springframework.web.context.WebApplicationContext;

// 실제 Servlet Container Listener 등록 구조 수집
public class ServletListenerCollectorAdapter extends AbstractCollectorAdapter {
    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public ServletListenerCollectorAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_SERVLET_LISTENER, "Servlet Listener 등록 정보 수집",
                Set.of(MapInBootConstants.FactType.FRAMEWORK_OBJECT));
    }

    @Override
    public CollectionResult collect(CollectionContext collectionContext) {
        if (collectionContext == null || collectionContext.applicationContext() == null
                || collectionContext.serviceId() == null || collectionContext.serviceId().isBlank()) {
            return CollectionResult.unavailable(id(), "Listener 수집 실행 문맥 또는 서비스 식별 정보 부재");
        }
        if (!(collectionContext.applicationContext() instanceof WebApplicationContext webContext)) {
            return CollectionResult.unavailable(id(), "ServletContext 미제공 환경");
        }

        ServletContext servletContext;
        try {
            servletContext = webContext.getServletContext();
        } catch (RuntimeException exception) {
            return unknown("ServletContext 조회 실패");
        }
        if (servletContext == null) return CollectionResult.unavailable(id(), "ServletContext 미제공 환경");

        Object tomcatContext;
        try {
            tomcatContext = ServletContainerMetadata.findTomcatContext(
                    collectionContext.applicationContext(), servletContext);
        } catch (ReflectiveOperationException | RuntimeException exception) {
            return unknown("Servlet Container Listener 메타데이터 조회 실패");
        }
        if (tomcatContext == null) return unknown("Servlet Container Listener 목록 미제공");

        List<Object> registeredListeners = new ArrayList<>();
        Object[] declaredListeners;
        try {
            addListeners(registeredListeners, ServletContainerMetadata.array(
                    ServletContainerMetadata.invoke(tomcatContext, "getApplicationEventListeners")));
            try {
                addListeners(registeredListeners, ServletContainerMetadata.array(
                        ServletContainerMetadata.invoke(tomcatContext, "getApplicationLifecycleListeners")));
            } catch (NoSuchMethodException exception) {
                // Tomcat 버전에 따라 Lifecycle Listener 배열 미제공
            }
            declaredListeners = ServletContainerMetadata.array(
                    ServletContainerMetadata.invoke(tomcatContext, "findApplicationListeners"));
        } catch (ReflectiveOperationException | RuntimeException exception) {
            return unknown("Servlet Container Listener 메타데이터 조회 실패");
        }

        List<Fact> facts = new ArrayList<>();
        List<Evidence> evidence = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        String ownerContextId = RuntimeData.contextScope(collectionContext.applicationContext());
        String contextSubjectKey = idGenerator.structuralKey("servlet-context", ownerContextId);
        boolean partial = false;

        Map<String, Integer> declarationOccurrences = new HashMap<>();
        for (Object value : declaredListeners) {
            if (!(value instanceof String listenerClass) || listenerClass.isBlank()) {
                partial = true;
                continue;
            }
            int occurrence = declarationOccurrences.merge(listenerClass, 1, Integer::sum);
            String subjectKey = idGenerator.structuralKey("servlet-listener-declaration", collectionContext.serviceId(),
                    ownerContextId, listenerClass, Integer.toString(occurrence));
            Map<String, String> attributes = baseAttributes(ownerContextId, contextSubjectKey,
                    MapInBootConstants.FrameworkObjectKind.LIFECYCLE_DECLARATION, listenerClass);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.SITE_KIND, "SERVLET_LISTENER_DECLARATION");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.DECLARED_TYPE, listenerClass);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME,
                    listenerClass + "#" + occurrence);
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_KIND, "LISTENER_CALLBACK");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.CALLBACK_KIND, "UNKNOWN");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.MANAGEMENT_CONDITION,
                    "DECLARED_CONTAINER_CALLBACK_CONDITION");
            attributes.put(MapInBootConstants.FrameworkObjectAttribute.EXECUTION_STATUS, "NOT_OBSERVED");
            addFact(collectionContext.serviceId(), subjectKey, attributes, EvidenceSource.RUNTIME,
                    "tomcat-listener-declaration:" + listenerClass, "Tomcat Listener 선언 메타데이터", facts, evidence);
        }

        Map<String, Integer> classOccurrences = new HashMap<>();
        for (Object listener : registeredListeners) {
            if (listener == null) {
                partial = true;
                continue;
            }
            try {
                Class<?> listenerClass = listener.getClass();
                List<String> eventDomains = eventDomains(listenerClass);
                if (eventDomains.isEmpty()) continue;
                String className = AopUtils.getTargetClass(listener).getName();
                int occurrence = classOccurrences.merge(className, 1, Integer::sum);
                String subjectKey = idGenerator.structuralKey("servlet-listener-registration",
                        collectionContext.serviceId(), ownerContextId, className, Integer.toString(occurrence));
                Map<String, String> attributes = baseAttributes(ownerContextId, contextSubjectKey,
                        MapInBootConstants.FrameworkObjectKind.LISTENER_REGISTRATION, className);
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME,
                        className + "#" + occurrence);
                attributes.put(MapInBootConstants.FrameworkObjectAttribute.EVENT_DOMAIN_COUNT,
                        Integer.toString(eventDomains.size()));
                for (int domainIndex = 0; domainIndex < eventDomains.size(); domainIndex++) {
                    attributes.put(MapInBootConstants.FrameworkObjectAttribute.EVENT_DOMAIN_PREFIX + domainIndex,
                            eventDomains.get(domainIndex));
                }
                addLifecycleCallbacks(attributes, eventDomains);
                addFact(collectionContext.serviceId(), subjectKey, attributes, EvidenceSource.RUNTIME,
                        "tomcat-listener:" + className, "Tomcat 실제 Listener 등록", facts, evidence);
            } catch (RuntimeException exception) {
                partial = true;
            }
        }

        for (Object value : declaredListeners) {
            if (!(value instanceof String listenerClass) || listenerClass.isBlank()) continue;
            boolean registered = facts.stream().anyMatch(fact ->
                    MapInBootConstants.FrameworkObjectKind.LISTENER_REGISTRATION.equals(
                            fact.attributes().get(MapInBootConstants.FactAttribute.OBJECT_KIND))
                            && listenerClass.equals(fact.attributes()
                                    .get(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE)));
            if (!registered) {
                partial = true;
                diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE,
                        "Listener 선언과 초기화된 등록 객체 불일치"));
            }
        }

        return new CollectionResult(id(), facts, evidence,
                partial ? AnalysisStatus.PARTIAL : AnalysisStatus.READY, diagnostics);
    }

    private CollectionResult unknown(String reason) {
        return new CollectionResult(id(), List.of(), List.of(), AnalysisStatus.UNKNOWN,
                List.of(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, reason)));
    }

    private Map<String, String> baseAttributes(String ownerContextId, String contextSubjectKey,
                                               String objectKind, String typeName) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND, objectKind);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, ownerContextId);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, ownerContextId);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_SUBJECT_KEY, contextSubjectKey);
        attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, "CONFIRMED");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE, typeName);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.EXPOSED_TYPE, typeName);
        return attributes;
    }

    private void addFact(String serviceId, String subjectKey, Map<String, String> attributes, EvidenceSource source,
                         String location, String summary, List<Fact> facts, List<Evidence> evidence) {
        String evidenceId = idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, "evidence|" + subjectKey);
        facts.add(new Fact(idGenerator.generate(serviceId, NodeType.FRAMEWORK_OBJECT, subjectKey),
                MapInBootConstants.FactType.FRAMEWORK_OBJECT, subjectKey, attributes, List.of(evidenceId)));
        evidence.add(new Evidence(evidenceId, source, location, summary));
    }

    private List<String> eventDomains(Class<?> type) {
        List<String> domains = new ArrayList<>();
        if (ServletContextListener.class.isAssignableFrom(type)) domains.add("SERVLET_CONTEXT");
        if (ServletContextAttributeListener.class.isAssignableFrom(type)) domains.add("SERVLET_CONTEXT_ATTRIBUTE");
        if (ServletRequestListener.class.isAssignableFrom(type)) domains.add("REQUEST");
        if (ServletRequestAttributeListener.class.isAssignableFrom(type)) domains.add("REQUEST_ATTRIBUTE");
        if (HttpSessionListener.class.isAssignableFrom(type)) domains.add("SESSION");
        if (HttpSessionAttributeListener.class.isAssignableFrom(type)) domains.add("SESSION_ATTRIBUTE");
        if (HttpSessionIdListener.class.isAssignableFrom(type)) domains.add("SESSION_ID");
        return List.copyOf(domains);
    }

    private void addLifecycleCallbacks(Map<String, String> attributes, List<String> eventDomains) {
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_COUNT,
                Integer.toString(eventDomains.size()));
        for (int index = 0; index < eventDomains.size(); index++) {
            String prefix = MapInBootConstants.FrameworkObjectAttribute.LIFECYCLE_CALLBACK_PREFIX + index + ".";
            attributes.put(prefix + "kind", eventDomains.get(index));
            attributes.put(prefix + "lifecycleKind", "LISTENER_CALLBACK");
            attributes.put(prefix + "managementCondition", "CONTAINER_EVENT_DISPATCH_CONDITION");
            attributes.put(prefix + "executionStatus", "NOT_OBSERVED");
        }
    }

    private void addListeners(List<Object> target, Object[] values) {
        for (Object value : values) {
            if (value != null && target.stream().noneMatch(existing -> existing == value)) target.add(value);
        }
    }

}
