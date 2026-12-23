package com.mapinboot.starter.collector;

import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.HandlerSignature;

import com.mapinboot.core.collection.AbstractCollectorAdapter;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.graph.StableIdGenerator;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.server.PathContainer;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.condition.PathPatternsRequestCondition;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

// Spring MVC Runtime Endpoint 수집기
public class EndpointMappingCollectorAdapter extends AbstractCollectorAdapter {
    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public EndpointMappingCollectorAdapter() {
        super(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING, "Spring MVC 등록 Endpoint 수집", Set.of(MapInBootConstants.FactType.ENDPOINT_MAPPING));
    }

    @Override
    public CollectionResult collect(CollectionContext context) {
        if (context == null || context.applicationContext() == null || isBlank(context.serviceId())) {
            return CollectionResult.unavailable(id(), "수집 실행 문맥 또는 서비스 식별 정보 부재");
        }

        ApplicationContext applicationContext = context.applicationContext();
        MvcContextInventory.Inventory inventory = MvcContextInventory.find(applicationContext);
        Map<String, RequestMappingHandlerMapping> mappings = new TreeMap<>();
        IdentityHashMap<RequestMappingHandlerMapping, Boolean> seen = new IdentityHashMap<>();
        for (ApplicationContext owner : inventory.contexts()) {
            if (!(owner instanceof ConfigurableApplicationContext configurable)) continue;
            var beanFactory = configurable.getBeanFactory();
            for (String name : beanFactory.getBeanNamesForType(RequestMappingHandlerMapping.class, false, false)) {
                if (!beanFactory.containsSingleton(name)) continue;
                Object bean = beanFactory.getSingleton(name);
                if (bean instanceof RequestMappingHandlerMapping mapping && seen.put(mapping, Boolean.TRUE) == null) {
                    mappings.put(MvcContextInventory.mappingName(inventory, applicationContext, owner, name), mapping);
                }
            }
        }
        if (mappings.isEmpty()) {
            return CollectionResult.unavailable(id(), "RequestMappingHandlerMapping 미등록");
        }

        List<Fact> facts = new ArrayList<>();
        List<Evidence> evidence = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        boolean partial = !inventory.complete();
        if (partial) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED,
                    "ServletContext의 DispatcherServlet 하위 MVC Context 일부 조회 실패"));
        }

        for (Map.Entry<String, RequestMappingHandlerMapping> mappingEntry : mappings.entrySet()) {
            List<Map.Entry<RequestMappingInfo, HandlerMethod>> entries;
            try {
                entries = new ArrayList<>(mappingEntry.getValue().getHandlerMethods().entrySet());
            } catch (RuntimeException exception) {
                partial = true;
                diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "HandlerMapping 등록 정보 조회 실패"));
                continue;
            }
            entries.sort(Comparator.comparing(entry -> entry.getKey().toString()));
            // 실제 등록된 Mapping을 수집하고 사용자 정의 조건은 평가 가능한 Endpoint로 추정하지 않음
            for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : entries) {
                try {
                    partial |= collectMapping(context.serviceId(), mappingEntry.getKey(), entry.getKey(), entry.getValue(), facts, evidence, diagnostics);
                } catch (RuntimeException exception) {
                    partial = true;
                    diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.ADAPTER_FAILED, "Endpoint 등록 정보 처리 실패"));
                }
            }
        }
        return new CollectionResult(id(), facts, evidence,
                partial ? AnalysisStatus.PARTIAL : AnalysisStatus.READY, diagnostics);
    }

    private boolean collectMapping(
            String serviceId,
            String mappingName,
            RequestMappingInfo mapping,
            HandlerMethod handlerMethod,
            List<Fact> facts,
            List<Evidence> evidence,
            List<AdapterDiagnostic> diagnostics
    ) {
        if (mapping.getCustomCondition() != null) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, "사용자 정의 Endpoint 조건 미지원"));
            return true;
        }
        String handler = handler(handlerMethod);
        List<String> methods = mapping.getMethodsCondition().getMethods().stream()
                .map(RequestMethod::name).sorted().toList();
        List<String> paths = mapping.getPatternValues().stream().filter(path -> !isBlank(path)).sorted().toList();
        if (isBlank(handler) || paths.isEmpty()) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, "Endpoint 필수 등록 정보 부재"));
            return true;
        }
        String pathPatternSettings = mvcPathPatternSettings(mapping);
        if ("UNKNOWN".equals(pathPatternSettings)) {
            diagnostics.add(new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE,
                    "MVC PathPattern 설정 확인 실패"));
        }
        if (methods.isEmpty()) {
            methods = List.of("ANY");
        }

        Map<String, String> conditions = conditions(mapping);
        String conditionKey = conditions.entrySet().stream()
                .map(entry -> entry.getKey() + "=" + entry.getValue())
                .collect(Collectors.joining("|"));
        for (String method : methods) {
            for (String path : paths) {
                String subjectKey = "endpoint|" + mappingName + "|" + method + "|" + path + "|" + handler + "|" + conditionKey;
                String evidenceId = idGenerator.generate(serviceId, NodeType.ENDPOINT, "evidence|" + subjectKey);
                Map<String, String> attributes = new TreeMap<>(conditions);
                attributes.put(MapInBootConstants.FactAttribute.HTTP_METHOD, method);
                attributes.put(MapInBootConstants.FactAttribute.PATH, path);
                attributes.put(MapInBootConstants.FactAttribute.HANDLER, handler);
                attributes.put(MapInBootConstants.FactAttribute.HANDLER_MAPPING, mappingName);
                attributes.put(MapInBootConstants.FactAttribute.MVC_PATH_PATTERN_SETTINGS, pathPatternSettings);
                facts.add(new Fact(
                        idGenerator.generate(serviceId, NodeType.ENDPOINT, "fact|" + subjectKey),
                        MapInBootConstants.FactType.ENDPOINT_MAPPING, subjectKey, attributes, List.of(evidenceId)));
                evidence.add(new Evidence(evidenceId, EvidenceSource.RUNTIME, mappingName + ":" + handler,
                        "등록 Endpoint: " + method + " " + path));
            }
        }
        return "UNKNOWN".equals(pathPatternSettings);
    }

    private String mvcPathPatternSettings(RequestMappingInfo mapping) {
        PathPatternsRequestCondition condition = mapping.getPathPatternsCondition();
        if (condition == null || condition.getPatterns().isEmpty()) {
            return "UNKNOWN";
        }

        boolean nonDefault = false;
        for (PathPattern pattern : condition.getPatterns()) {
            PathPatternValues actual = pathPatternValues(pattern);
            if (actual == null) {
                return "UNKNOWN";
            }
            PathPatternValues defaults;
            try {
                PathPattern defaultPattern = PathPatternParser.defaultInstance.parse(pattern.getPatternString());
                defaults = pathPatternValues(defaultPattern);
            } catch (RuntimeException exception) {
                return "UNKNOWN";
            }
            if (defaults == null) {
                return "UNKNOWN";
            }
            if (!actual.equals(defaults)) {
                nonDefault = true;
            }
        }
        return nonDefault ? "NON_DEFAULT" : "DEFAULT";
    }

    private PathPatternValues pathPatternValues(PathPattern pattern) {
        Boolean caseSensitive = readField(pattern, "caseSensitive", Boolean.class);
        PathContainer.Options options = readField(pattern, "pathOptions", PathContainer.Options.class);
        if (caseSensitive == null || options == null) {
            return null;
        }
        return new PathPatternValues(caseSensitive, options.separator(), options.shouldDecodeAndParseSegments());
    }

    private <T> T readField(Object target, String name, Class<T> type) {
        if (target == null) {
            return null;
        }
        try {
            Field field = target.getClass().getDeclaredField(name);
            if (!field.trySetAccessible()) {
                return null;
            }
            Object value = field.get(target);
            return type.isInstance(value) ? type.cast(value) : null;
        } catch (ReflectiveOperationException | SecurityException exception) {
            return null;
        }
    }

    private Map<String, String> conditions(RequestMappingInfo mapping) {
        Map<String, String> conditions = new TreeMap<>();
        addCondition(conditions, "params", mapping.getParamsCondition().getExpressions().stream()
                .map(Object::toString).sorted().toList());
        addCondition(conditions, "headers", mapping.getHeadersCondition().getExpressions().stream()
                .map(Object::toString).sorted().toList());
        addCondition(conditions, "consumes", mapping.getConsumesCondition().getExpressions().stream()
                .map(Object::toString).sorted().toList());
        addCondition(conditions, "produces", mapping.getProducesCondition().getExpressions().stream()
                .map(Object::toString).sorted().toList());
        if (mapping.getVersionCondition() != null && !isBlank(mapping.getVersionCondition().getVersion())) {
            conditions.put("version", mapping.getVersionCondition().getVersion());
        }
        return conditions;
    }

    private void addCondition(Map<String, String> conditions, String name, List<String> values) {
        if (!values.isEmpty()) {
            conditions.put(name, String.join(",", values));
        }
    }

    private String handler(HandlerMethod handlerMethod) {
        if (handlerMethod == null || handlerMethod.getBeanType() == null || handlerMethod.getMethod() == null) {
            return null;
        }
        Method method = handlerMethod.getMethod();
        return HandlerSignature.format(handlerMethod.getBeanType().getName(), method.getName(),
                java.util.Arrays.asList(method.getParameterTypes()).stream().map(Class::getName).toList());
    }


    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private record PathPatternValues(boolean caseSensitive, char separator, boolean decodeAndParseSegments) {
    }
}
