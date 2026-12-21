package com.mapinboot.security.analyzer;

import com.mapinboot.security.common.SecurityConstants;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.AbstractAnalysisAdapter;
import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisResult;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.graph.StableIdGenerator;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.springframework.http.server.PathContainer;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

// Endpoint request set과 최초 적용 SecurityFilterChain 관계 분석
public class EndpointChainMatchingAnalysisAdapter extends AbstractAnalysisAdapter {
    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public EndpointChainMatchingAnalysisAdapter() {
        super(SecurityConstants.AdapterId.SECURITY_ENDPOINT_CHAIN_MATCHING, "Endpoint 최초 적용 SecurityFilterChain 분석",
                Set.of("MATCHED_BY", "SECURED_BY"));
    }

    @Override
    public AnalysisResult analyze(AnalysisContext context) {
        if (context == null || context.collectionReport() == null || isBlank(context.serviceId())) {
            return unknown("분석 입력 또는 서비스 식별자 부재");
        }

        CollectionReport report = context.collectionReport();
        List<Fact> endpoints = report.facts().stream()
                .filter(fact -> fact != null && MapInBootConstants.FactType.ENDPOINT_MAPPING.equals(fact.type()))
                .toList();
        List<Fact> chains = report.facts().stream()
                .filter(fact -> fact != null && MapInBootConstants.FactType.SECURITY_CHAIN.equals(fact.type()))
                .toList();
        List<Fact> policies = report.facts().stream()
                .filter(fact -> fact != null && MapInBootConstants.FactType.URL_AUTHORIZATION.equals(fact.type()))
                .toList();

        AnalysisStatus endpointStatus = report.statusByAdapter().get(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING);
        AnalysisStatus chainStatus = report.statusByAdapter().get(SecurityConstants.AdapterId.SECURITY_CHAIN);
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        if (endpointStatus == null || chainStatus == null) {
            diagnostics.add(diagnostic("Endpoint 또는 SecurityChain 수집 상태 부재"));
            return result(List.of(), AnalysisStatus.UNKNOWN, diagnostics);
        }
        if (endpointStatus == AnalysisStatus.UNKNOWN || endpoints.isEmpty()) {
            diagnostics.add(diagnostic("Endpoint Fact 부재 또는 수집 상태 UNKNOWN"));
            return result(List.of(), AnalysisStatus.UNKNOWN, diagnostics);
        }
        if (chainStatus == AnalysisStatus.UNKNOWN || chains.isEmpty()) {
            diagnostics.add(diagnostic("SecurityChain Fact 부재 또는 수집 상태 UNKNOWN"));
            return result(List.of(), AnalysisStatus.UNKNOWN, diagnostics);
        }
        boolean partialCollection = false;
        if (endpointStatus != AnalysisStatus.READY) {
            diagnostics.add(diagnostic("Endpoint 수집 상태 불완전"));
            partialCollection = true;
        }
        if (chainStatus != AnalysisStatus.READY) {
            diagnostics.add(diagnostic("SecurityChain 수집 상태 불완전"));
            partialCollection = true;
        }

        List<ChainFact> orderedChains = orderChains(chains, diagnostics);
        if (orderedChains == null) {
            return result(List.of(), AnalysisStatus.UNKNOWN, diagnostics);
        }
        if (orderedChains.stream().map(ChainFact::proxyBeanName).distinct().count() > 1) {
            diagnostics.add(diagnostic("복수 FilterChainProxy 사이의 전역 Chain 순서 미확인"));
            return result(List.of(), AnalysisStatus.UNKNOWN, diagnostics);
        }

        PolicyCollection policyCollection = validatePolicyCollection(
                orderPolicies(policies, diagnostics), policies, orderedChains, diagnostics);
        List<Relation> relations = new ArrayList<>();
        boolean partial = partialCollection || policyCollection.partial();
        for (Fact endpoint : endpoints) {
            EndpointRequest request = endpointRequest(endpoint);
            if (request == null) {
                partial = true;
                diagnostics.add(diagnostic("Endpoint request set 구조 불완전: " + endpoint.subjectKey()));
                continue;
            }

            boolean resolved = false;
            int expectedOrder = 1;
            for (ChainFact chain : orderedChains) {
                if (chain.order() != expectedOrder) {
                    partial = true;
                    diagnostics.add(diagnostic("SecurityChain 순서 공백으로 후속 적용 여부 불확실"));
                    resolved = true;
                    break;
                }
                expectedOrder++;
                Coverage coverage = coverage(chain.matcher(), request);
                if (coverage == Coverage.ALL) {
                    // 실제 FilterChainProxy와 같은 등록 순서에서 첫 확정 일치만 적용
                    relations.add(relation(context.serviceId(), endpoint, chain.fact()));
                    PolicySelection policy = selectPolicy(policyCollection, chain, request, endpoint, endpoints);
                    if (policy.coverage() == Coverage.ALL) {
                        relations.add(securedBy(context.serviceId(), endpoint, policy.policy().fact(),
                                policy.additionalEvidenceIds()));
                    } else if (policy.coverage() == Coverage.PARTIAL || policy.coverage() == Coverage.UNKNOWN) {
                        partial = true;
                        diagnostics.add(diagnostic("URL Authorization 정책 적용 여부 불확실: "
                                + chain.fact().subjectKey()));
                    }
                    resolved = true;
                    break;
                }
                if (coverage == Coverage.PARTIAL || coverage == Coverage.UNKNOWN) {
                    // 앞선 Chain의 적용 여부가 불확실하면 뒤 Chain을 선택하지 않음
                    partial = true;
                    diagnostics.add(diagnostic("선행 Chain 적용 여부 불확실: " + chain.fact().subjectKey()));
                    resolved = true;
                    break;
                }
            }
            if (!resolved) {
                // 모든 Chain 비적용 상태는 별도 CHAIN_MISSING 관계 없이 보존
            }
        }

        RelationAggregation aggregation = aggregateSecuredBy(relations, diagnostics);
        return result(aggregation.relations(),
                partial || aggregation.partial() ? AnalysisStatus.PARTIAL : AnalysisStatus.READY,
                diagnostics);
    }

    @Override
    public Set<String> requiredFactTypes() {
        // Core 전역 수집 게이트 우회 및 Endpoint·Chain 개별 상태 검증
        return Set.of();
    }

    private List<ChainFact> orderChains(List<Fact> facts, List<AdapterDiagnostic> diagnostics) {
        List<ChainFact> result = new ArrayList<>();
        Set<String> orders = new LinkedHashSet<>();
        for (Fact fact : facts) {
            String chainKey = fact.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY);
            String proxyBeanName = fact.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME);
            String orderValue = fact.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER);
            String matcherType = fact.attributes().get(MapInBootConstants.FactAttribute.MATCHER_TYPE);
            if (isBlank(fact.subjectKey()) || isBlank(chainKey) || isBlank(proxyBeanName)
                    || isBlank(orderValue) || isBlank(matcherType)) {
                diagnostics.add(diagnostic("SecurityChain Fact 구조 불완전: " + fact.subjectKey()));
                return null;
            }
            int order;
            try {
                order = Integer.parseInt(orderValue);
            } catch (NumberFormatException exception) {
                diagnostics.add(diagnostic("SecurityChain 순서 해석 실패: " + fact.subjectKey()));
                return null;
            }
            if (order < 1 || !orders.add(proxyBeanName + "|" + order)) {
                diagnostics.add(diagnostic("SecurityChain 순서 중복 또는 부적합: " + fact.subjectKey()));
                return null;
            }
            MatcherExpression matcher = matcher(fact);
            result.add(new ChainFact(fact, proxyBeanName, order, matcher));
        }
        result.sort(Comparator.comparingInt(ChainFact::order).thenComparing(chain -> chain.fact().subjectKey()));
        return result;
    }

    private PolicyCollection orderPolicies(List<Fact> facts, List<AdapterDiagnostic> diagnostics) {
        Map<String, List<PolicyFact>> byChainKey = new TreeMap<>();
        Set<String> orders = new LinkedHashSet<>();
        boolean partial = false;
        for (Fact fact : facts) {
            String chainKey = fact.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY);
            String proxyBeanName = fact.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME);
            String chainOrderValue = fact.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER);
            String policyOrderValue = fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_ORDER);
            String policyKind = fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND);
            String matcherType = fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_MATCHER_TYPE);
            String policySource = fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE);
            if (isBlank(fact.subjectKey()) || isBlank(chainKey) || isBlank(proxyBeanName)
                    || isBlank(chainOrderValue) || isBlank(policyOrderValue)
                    || isBlank(policyKind) || isBlank(matcherType) || !"URL".equals(policySource)) {
                diagnostics.add(diagnostic("URL Authorization Fact 구조 불완전: " + fact.subjectKey()));
                partial = true;
                continue;
            }
            int chainOrder;
            int policyOrder;
            try {
                chainOrder = Integer.parseInt(chainOrderValue);
                policyOrder = Integer.parseInt(policyOrderValue);
            } catch (NumberFormatException exception) {
                diagnostics.add(diagnostic("URL Authorization 순서 해석 실패: " + fact.subjectKey()));
                partial = true;
                continue;
            }
            String orderKey = chainKey + "|" + policyOrder;
            if (chainOrder < 1 || policyOrder < 1 || !orders.add(orderKey)) {
                diagnostics.add(diagnostic("URL Authorization 정책 순서 중복 또는 부적합: " + fact.subjectKey()));
                partial = true;
                continue;
            }
            byChainKey.computeIfAbsent(chainKey, ignored -> new ArrayList<>())
                    .add(new PolicyFact(fact, proxyBeanName, chainOrder, policyOrder));
        }
        byChainKey.values().forEach(values -> values.sort(Comparator.comparingInt(PolicyFact::order)
                .thenComparing(policy -> policy.fact().subjectKey())));
        return new PolicyCollection(byChainKey, partial);
    }

    private PolicyCollection validatePolicyCollection(
            PolicyCollection collection,
            List<Fact> facts,
            List<ChainFact> chains,
            List<AdapterDiagnostic> diagnostics
    ) {
        Set<String> incompleteChainKeys = new LinkedHashSet<>(collection.incompleteChainKeys());
        Map<String, ChainFact> chainsByKey = new TreeMap<>();
        for (ChainFact chain : chains) {
            chainsByKey.put(chain.fact().attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), chain);
        }

        Set<String> orders = new LinkedHashSet<>();
        for (Fact fact : facts) {
            String chainKey = fact.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY);
            if (isBlank(chainKey)) {
                continue;
            }
            if (isBlank(fact.subjectKey())
                    || isBlank(fact.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME))
                    || isBlank(fact.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER))
                    || isBlank(fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_ORDER))
                    || isBlank(fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND))
                    || isBlank(fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_MATCHER_TYPE))
                    || !"URL".equals(fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE))) {
                incompleteChainKeys.add(chainKey);
                continue;
            }
            String orderValue = fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_ORDER);
            int order;
            try {
                order = Integer.parseInt(orderValue);
            } catch (NumberFormatException exception) {
                incompleteChainKeys.add(chainKey);
                continue;
            }
            if (!orders.add(chainKey + "|" + order)) {
                incompleteChainKeys.add(chainKey);
            }
            ChainFact chain = chainsByKey.get(chainKey);
            String proxyBeanName = fact.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME);
            String chainOrderValue = fact.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER);
            if (chain == null || proxyBeanName == null || chainOrderValue == null
                    || !proxyBeanName.equals(chain.proxyBeanName())
                    || !chainOrderValue.equals(Integer.toString(chain.order()))) {
                incompleteChainKeys.add(chainKey);
            }
        }

        for (Map.Entry<String, List<PolicyFact>> entry : collection.byChainKey().entrySet()) {
            int expectedOrder = 1;
            for (PolicyFact policy : entry.getValue()) {
                if (policy.order() != expectedOrder) {
                    incompleteChainKeys.add(entry.getKey());
                    diagnostics.add(diagnostic("URL Authorization policy order is not contiguous: "
                            + policy.fact().subjectKey()));
                }
                expectedOrder++;
            }
        }
        return new PolicyCollection(collection.byChainKey(), incompleteChainKeys,
                collection.partial() || !incompleteChainKeys.isEmpty());
    }

    private PolicySelection selectPolicy(
            PolicyCollection collection,
            ChainFact chain,
            EndpointRequest endpoint,
            Fact endpointFact,
            List<Fact> endpoints
    ) {
        String chainKey = chain.fact().attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY);
        List<PolicyFact> policies = collection.byChainKey().get(chainKey);
        if (policies == null || policies.isEmpty()) {
            return new PolicySelection(Coverage.NONE, null);
        }
        if (collection.incompleteChainKeys().contains(chainKey)) {
            return new PolicySelection(Coverage.UNKNOWN, null);
        }
        Set<String> shadowEvidence = new TreeSet<>();
        for (PolicyFact policy : policies) {
            if (!policyMatchesChain(policy, chain)) {
                return new PolicySelection(Coverage.UNKNOWN, null);
            }
            MatcherExpression matcher = policyMatcher(policy.fact());
            Coverage coverage = coverage(matcher, endpoint);
            if (coverage == Coverage.ALL) {
                // 현재 Chain에서 처음 일치한 정책만 확정하고 뒤 정책은 shadowing 처리
                return knownPolicy(policy.fact().attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND))
                        ? new PolicySelection(Coverage.ALL, policy, List.copyOf(shadowEvidence))
                        : new PolicySelection(Coverage.UNKNOWN, null);
            }
            Fact shadowedSibling = coverage == Coverage.PARTIAL
                    ? shadowedLiteralSibling(policy.fact(), matcher, endpointFact, endpoint, endpoints) : null;
            if (shadowedSibling != null) {
                shadowEvidence.addAll(shadowedSibling.evidenceIds());
                continue;
            }
            if (coverage == Coverage.PARTIAL || coverage == Coverage.UNKNOWN) {
                return new PolicySelection(Coverage.UNKNOWN, null);
            }
        }
        return new PolicySelection(Coverage.NONE, null);
    }

    private Fact shadowedLiteralSibling(
            Fact policy,
            MatcherExpression matcher,
            Fact endpointFact,
            EndpointRequest endpoint,
            List<Fact> endpoints
    ) {
        if (!Set.of("PATH", "METHOD_PATH").contains(matcher.type())
                || !"DEFAULT".equals(policy.attributes().get(MapInBootConstants.FactAttribute.PATH_PATTERN_SETTINGS))
                || "ANY".equals(endpoint.method()) || !"DEFAULT".equals(endpoint.mvcPathPatternSettings())
                || hasRequestConditions(endpointFact)) {
            return null;
        }
        if (matcher.method() != null && !matcher.method().equals(endpoint.method())) {
            return null;
        }
        String handlerMapping = endpointFact.attributes().get(MapInBootConstants.FactAttribute.HANDLER_MAPPING);
        if (isBlank(handlerMapping) || !hasSingleUnconstrainedVariable(endpoint.path())) {
            return null;
        }
        PathPattern policyPattern = parsePathPattern(matcher.path());
        PathPattern endpointPattern = parsePathPattern(endpoint.path());
        if (policyPattern == null || policyPattern.hasPatternSyntax()
                || endpointPattern == null || !endpointPattern.matches(PathContainer.parsePath(matcher.path()))) {
            return null;
        }

        List<Fact> siblings = endpoints.stream()
                .filter(candidate -> !candidate.subjectKey().equals(endpointFact.subjectKey()))
                .filter(candidate -> handlerMapping.equals(candidate.attributes().get(MapInBootConstants.FactAttribute.HANDLER_MAPPING)))
                .filter(candidate -> !isBlank(candidate.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                        && !candidate.attributes().get(MapInBootConstants.FactAttribute.HANDLER).equals(endpointFact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)))
                .filter(candidate -> endpoint.method().equals(candidate.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD)))
                .filter(candidate -> "DEFAULT".equals(candidate.attributes().get(MapInBootConstants.FactAttribute.MVC_PATH_PATTERN_SETTINGS)))
                .filter(candidate -> !hasRequestConditions(candidate))
                .filter(candidate -> matcher.path().equals(candidate.attributes().get(MapInBootConstants.FactAttribute.PATH)))
                .toList();
        if (siblings.size() != 1 || siblings.get(0).evidenceIds().isEmpty()) {
            return null;
        }
        PathPattern siblingPattern = parsePathPattern(siblings.get(0).attributes().get(MapInBootConstants.FactAttribute.PATH));
        return siblingPattern != null && !siblingPattern.hasPatternSyntax()
                && PathPattern.SPECIFICITY_COMPARATOR.compare(siblingPattern, endpointPattern) < 0
                ? siblings.get(0) : null;
    }

    private boolean hasSingleUnconstrainedVariable(String path) {
        List<String> segments = splitPathSegments(path);
        if (segments == null) {
            return false;
        }
        int variables = 0;
        for (String segment : segments) {
            if (segment.startsWith("{") && segment.endsWith("}")
                    && segment.indexOf(':') < 0 && segment.indexOf('*') < 0) {
                variables++;
            } else if (segment.contains("{") || segment.contains("}") || segment.contains("*")
                    || segment.contains("?")) {
                return false;
            }
        }
        return variables == 1;
    }

    private boolean hasRequestConditions(Fact endpoint) {
        return List.of("params", "headers", "consumes", "produces", "version").stream()
                .anyMatch(key -> !isBlank(endpoint.attributes().get(key)));
    }

    private boolean policyMatchesChain(PolicyFact policy, ChainFact chain) {
        return policy.fact().attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY).equals(chain.fact().attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY))
                && policy.proxyBeanName().equals(chain.proxyBeanName())
                && policy.chainOrder() == chain.order();
    }

    private boolean knownPolicy(String policyKind) {
        return Set.of("PERMIT_ALL", "DENY_ALL", "AUTHENTICATED", "FULLY_AUTHENTICATED",
                "AUTHORITY_REQUIRED", "COMPOSITE_AUTHORITY").contains(policyKind);
    }

    private EndpointRequest endpointRequest(Fact fact) {
        String method = fact.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD);
        String path = fact.attributes().get(MapInBootConstants.FactAttribute.PATH);
        String mvcPathPatternSettings = fact.attributes().get(MapInBootConstants.FactAttribute.MVC_PATH_PATTERN_SETTINGS);
        if (isBlank(fact.subjectKey()) || isBlank(method) || isBlank(path)) {
            return null;
        }
        if (isBlank(mvcPathPatternSettings)) {
            mvcPathPatternSettings = "UNKNOWN";
        }
        if (!"ANY".equals(method) && !method.equals(method.toUpperCase(Locale.ROOT))) {
            return null;
        }
        return new EndpointRequest(method, path, mvcPathPatternSettings);
    }

    private MatcherExpression matcher(Fact fact) {
        String type = fact.attributes().get(MapInBootConstants.FactAttribute.MATCHER_TYPE);
        String condition = fact.attributes().get(MapInBootConstants.FactAttribute.MATCHER_CONDITION);
        if (isBlank(type) || isBlank(condition)) {
            return MatcherExpression.invalid();
        }
        if ("ANY".equals(type)) {
            return "ANY".equals(condition) ? new MatcherExpression("ANY", null, null, List.of(), true)
                    : MatcherExpression.invalid();
        }
        if (condition.contains("/") && !"DEFAULT".equals(fact.attributes().get(MapInBootConstants.FactAttribute.PATH_PATTERN_SETTINGS))) {
            return MatcherExpression.invalid();
        }
        if ("PATH".equals(type)) {
            return new MatcherExpression("PATH", null, condition, List.of(), true);
        }
        if ("METHOD_PATH".equals(type)) {
            String method = fact.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD);
            int separator = condition.indexOf(' ');
            if (isBlank(method) && separator > 0) {
                method = condition.substring(0, separator);
            }
            String path = separator > 0 ? condition.substring(separator + 1) : null;
            if (isBlank(method) || isBlank(path)) {
                return MatcherExpression.invalid();
            }
            return new MatcherExpression("METHOD_PATH", method, path, List.of(), true);
        }
        MatcherExpression parsed = parseExpression(condition);
        return parsed.valid() && type.equals(parsed.type()) ? parsed : MatcherExpression.invalid();
    }

    private MatcherExpression policyMatcher(Fact fact) {
        String type = fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_MATCHER_TYPE);
        String condition = fact.attributes().get(MapInBootConstants.FactAttribute.POLICY_MATCHER_CONDITION);
        if (isBlank(type) || isBlank(condition)) {
            return MatcherExpression.invalid();
        }
        if ("ANY".equals(type)) {
            return "ANY".equals(condition) ? new MatcherExpression("ANY", null, null, List.of(), true)
                    : MatcherExpression.invalid();
        }
        if (condition.contains("/") && !"DEFAULT".equals(fact.attributes().get(MapInBootConstants.FactAttribute.PATH_PATTERN_SETTINGS))) {
            return MatcherExpression.invalid();
        }
        if ("PATH".equals(type)) {
            return new MatcherExpression("PATH", null, condition, List.of(), true);
        }
        if ("METHOD_PATH".equals(type)) {
            int separator = condition.indexOf(' ');
            if (separator <= 0 || isBlank(condition.substring(separator + 1))) {
                return MatcherExpression.invalid();
            }
            return new MatcherExpression("METHOD_PATH", condition.substring(0, separator),
                    condition.substring(separator + 1), List.of(), true);
        }
        MatcherExpression parsed = parseExpression(condition);
        return parsed.valid() && type.equals(parsed.type()) ? parsed : MatcherExpression.invalid();
    }

    private MatcherExpression parseExpression(String value) {
        if (isBlank(value)) {
            return MatcherExpression.invalid();
        }
        String expression = value.trim();
        if ("ANY".equals(expression)) {
            return new MatcherExpression("ANY", null, null, List.of(), true);
        }
        for (String type : List.of("NOT", "AND", "OR")) {
            String prefix = type + "(";
            if (expression.startsWith(prefix) && expression.endsWith(")")) {
                String inner = expression.substring(prefix.length(), expression.length() - 1);
                if ("NOT".equals(type)) {
                    MatcherExpression child = parseExpression(inner);
                    return child.valid()
                            ? new MatcherExpression("NEGATED", null, null, List.of(child), true)
                            : MatcherExpression.invalid();
                }
                List<String> parts = splitTopLevel(inner);
                if (parts.isEmpty()) {
                    return MatcherExpression.invalid();
                }
                List<MatcherExpression> children = parts.stream().map(this::parseExpression).toList();
                return children.stream().allMatch(MatcherExpression::valid)
                        ? new MatcherExpression(type, null, null, children, true)
                        : MatcherExpression.invalid();
            }
        }
        int separator = expression.indexOf(' ');
        if (separator > 0 && isHttpMethod(expression.substring(0, separator))) {
            String path = expression.substring(separator + 1);
            return isBlank(path)
                    ? MatcherExpression.invalid()
                    : new MatcherExpression("METHOD_PATH", expression.substring(0, separator), path, List.of(), true);
        }
        return expression.startsWith("/")
                ? new MatcherExpression("PATH", null, expression, List.of(), true)
                : MatcherExpression.invalid();
    }

    private List<String> splitTopLevel(String value) {
        List<String> result = new ArrayList<>();
        int depth = 0;
        int start = 0;
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character == '(') {
                depth++;
            } else if (character == ')') {
                depth--;
                if (depth < 0) {
                    return List.of();
                }
            } else if (character == ',' && depth == 0) {
                String part = value.substring(start, index).trim();
                if (part.isEmpty()) {
                    return List.of();
                }
                result.add(part);
                start = index + 1;
            }
        }
        if (depth != 0) {
            return List.of();
        }
        String last = value.substring(start).trim();
        if (last.isEmpty()) {
            return List.of();
        }
        result.add(last);
        return result;
    }

    private Coverage coverage(MatcherExpression matcher, EndpointRequest endpoint) {
        if (!matcher.valid()) {
            return Coverage.UNKNOWN;
        }
        return switch (matcher.type()) {
            case "ANY" -> Coverage.ALL;
            case "PATH" -> pathCoverage(matcher.path(), endpoint.path(), endpoint.mvcPathPatternSettings());
            case "METHOD_PATH" -> combine(
                    methodCoverage(matcher.method(), endpoint.method()),
                    pathCoverage(matcher.path(), endpoint.path(), endpoint.mvcPathPatternSettings()));
            case "NEGATED" -> invert(coverage(matcher.children().get(0), endpoint));
            case "AND" -> all(matcher.children(), endpoint);
            case "OR" -> any(matcher.children(), endpoint);
            default -> Coverage.UNKNOWN;
        };
    }

    private Coverage all(List<MatcherExpression> matchers, EndpointRequest endpoint) {
        boolean all = true;
        for (MatcherExpression matcher : matchers) {
            Coverage coverage = coverage(matcher, endpoint);
            if (coverage == Coverage.NONE) {
                return Coverage.NONE;
            }
            if (coverage != Coverage.ALL) {
                all = false;
            }
        }
        return all ? Coverage.ALL : Coverage.UNKNOWN;
    }

    private Coverage any(List<MatcherExpression> matchers, EndpointRequest endpoint) {
        boolean allNone = true;
        for (MatcherExpression matcher : matchers) {
            Coverage coverage = coverage(matcher, endpoint);
            if (coverage == Coverage.ALL) {
                return Coverage.ALL;
            }
            if (coverage != Coverage.NONE) {
                allNone = false;
            }
        }
        return allNone ? Coverage.NONE : Coverage.UNKNOWN;
    }

    private Coverage methodCoverage(String matcherMethod, String endpointMethod) {
        if ("ANY".equals(endpointMethod)) {
            return Coverage.PARTIAL;
        }
        if (isBlank(matcherMethod) || "ANY".equals(matcherMethod)) {
            return Coverage.ALL;
        }
        return matcherMethod.equalsIgnoreCase(endpointMethod) ? Coverage.ALL : Coverage.NONE;
    }

    // PathPattern 실제 매칭 및 동적 request set 포함관계 보수 판정
    private Coverage pathCoverage(String matcherPath, String endpointPath, String mvcPathPatternSettings) {
        if (isBlank(matcherPath) || isBlank(endpointPath)) {
            return Coverage.UNKNOWN;
        }
        if (!"DEFAULT".equals(mvcPathPatternSettings)) {
            return Coverage.UNKNOWN;
        }

        PathPattern matcherPattern = parsePathPattern(matcherPath);
        PathPattern endpointPattern = parsePathPattern(endpointPath);
        if (matcherPattern == null || endpointPattern == null) {
            return Coverage.UNKNOWN;
        }
        if (matcherPath.equals(endpointPath)) {
            return Coverage.ALL;
        }

        if (!endpointPattern.hasPatternSyntax()) {
            return matcherPattern.matches(PathContainer.parsePath(endpointPath))
                    ? Coverage.ALL : Coverage.NONE;
        }
        if (!matcherPattern.hasPatternSyntax()) {
            return endpointPattern.matches(PathContainer.parsePath(matcherPath))
                    ? Coverage.PARTIAL : Coverage.NONE;
        }
        return comparePathShapes(pathShape(matcherPath), pathShape(endpointPath));
    }

    private PathPattern parsePathPattern(String path) {
        try {
            return PathPatternParser.defaultInstance.parse(path);
        } catch (RuntimeException exception) {
            return null;
        }
    }

    private PathShape pathShape(String path) {
        List<String> rawSegments = splitPathSegments(path);
        if (rawSegments == null) {
            return null;
        }
        boolean catchAll = !rawSegments.isEmpty()
                && ("**".equals(rawSegments.get(rawSegments.size() - 1))
                        || isPathRestVariable(rawSegments.get(rawSegments.size() - 1)));
        if (catchAll) {
            rawSegments.remove(rawSegments.size() - 1);
        }
        return new PathShape(rawSegments.stream().map(this::pathSegment).toList(), catchAll);
    }

    private List<String> splitPathSegments(String path) {
        if (!path.startsWith("/")) {
            return null;
        }
        if ("/".equals(path)) {
            return new ArrayList<>();
        }
        List<String> segments = new ArrayList<>();
        StringBuilder segment = new StringBuilder();
        int braceDepth = 0;
        for (int index = 1; index < path.length(); index++) {
            char character = path.charAt(index);
            if (character == '/' && braceDepth > 0) {
                return null;
            }
            if (character == '/' && braceDepth == 0) {
                segments.add(segment.toString());
                segment.setLength(0);
                continue;
            }
            if (character == '{') {
                braceDepth++;
            } else if (character == '}') {
                braceDepth--;
                if (braceDepth < 0) {
                    return null;
                }
            }
            segment.append(character);
        }
        if (braceDepth != 0) {
            return null;
        }
        segments.add(segment.toString());
        return segments;
    }

    private PathSegment pathSegment(String value) {
        if ("*".equals(value) || isPathVariable(value)) {
            return new PathSegment(PathSegmentKind.ANY, value, "", "");
        }
        int wildcard = value.indexOf('*');
        if (wildcard >= 0 && value.indexOf('*', wildcard + 1) < 0
                && !containsUnsupportedSegmentSyntax(value)) {
            return new PathSegment(PathSegmentKind.GLOB, value,
                    value.substring(0, wildcard), value.substring(wildcard + 1));
        }
        if (containsUnsupportedSegmentSyntax(value)) {
            return new PathSegment(PathSegmentKind.UNKNOWN, value, "", "");
        }
        return new PathSegment(PathSegmentKind.LITERAL, value, "", "");
    }

    private boolean containsUnsupportedSegmentSyntax(String value) {
        return value.indexOf('?') >= 0 || value.indexOf('{') >= 0 || value.indexOf('}') >= 0
                || value.indexOf('[') >= 0 || value.indexOf(']') >= 0 || value.indexOf('\\') >= 0
                || value.indexOf('*') >= 0 && value.indexOf('*') != value.lastIndexOf('*');
    }

    private boolean isPathVariable(String segment) {
        return segment.length() > 2 && segment.charAt(0) == '{' && segment.charAt(segment.length() - 1) == '}'
                && isPathIdentifier(segment.substring(1, segment.length() - 1));
    }

    private boolean isPathRestVariable(String segment) {
        return segment.length() > 3 && segment.startsWith("{*") && segment.endsWith("}")
                && isPathIdentifier(segment.substring(2, segment.length() - 1));
    }

    private boolean isPathIdentifier(String value) {
        if (value.isEmpty() || !(Character.isLetter(value.charAt(0)) || value.charAt(0) == '_')) {
            return false;
        }
        for (int index = 1; index < value.length(); index++) {
            char character = value.charAt(index);
            if (!Character.isLetterOrDigit(character) && character != '_') {
                return false;
            }
        }
        return true;
    }

    private Coverage comparePathShapes(PathShape matcher, PathShape endpoint) {
        if (matcher == null || endpoint == null) {
            return Coverage.UNKNOWN;
        }
        int matcherSize = matcher.segments().size();
        int endpointSize = endpoint.segments().size();
        if (!matcher.catchAll() && !endpoint.catchAll() && matcherSize != endpointSize) {
            return Coverage.NONE;
        }
        if (matcher.catchAll() && !endpoint.catchAll() && endpointSize < matcherSize) {
            return Coverage.NONE;
        }
        if (!matcher.catchAll() && endpoint.catchAll() && matcherSize < endpointSize) {
            return Coverage.NONE;
        }

        Coverage result = Coverage.ALL;
        int commonSize = Math.min(matcherSize, endpointSize);
        for (int index = 0; index < commonSize; index++) {
            result = combinePathCoverage(result,
                    segmentCoverage(matcher.segments().get(index), endpoint.segments().get(index)));
            if (result == Coverage.NONE) {
                return Coverage.NONE;
            }
        }

        if (matcher.catchAll() && endpoint.catchAll() && endpointSize < matcherSize) {
            // Endpoint catch-all이 Matcher의 추가 Prefix를 만족할 경로와 더 짧은 경로를 함께 허용함.
            for (int index = endpointSize; index < matcherSize; index++) {
                result = combinePathCoverage(result,
                        segmentCoverage(matcher.segments().get(index), new PathSegment(PathSegmentKind.ANY, "*", "", "")));
                if (result == Coverage.NONE) {
                    return Coverage.NONE;
                }
            }
            return result == Coverage.UNKNOWN ? Coverage.UNKNOWN : Coverage.PARTIAL;
        }

        if (!matcher.catchAll() && endpoint.catchAll()) {
            // Finite Matcher가 Endpoint의 최소 경로를 포함해도 Endpoint catch-all의 긴 경로는 포함하지 못함.
            for (int index = endpointSize; index < matcherSize; index++) {
                result = combinePathCoverage(result,
                        segmentCoverage(matcher.segments().get(index), new PathSegment(PathSegmentKind.ANY, "*", "", "")));
                if (result == Coverage.NONE) {
                    return Coverage.NONE;
                }
            }
            return result == Coverage.UNKNOWN ? Coverage.UNKNOWN : Coverage.PARTIAL;
        }
        return result;
    }

    private Coverage segmentCoverage(PathSegment matcher, PathSegment endpoint) {
        if (matcher.kind() == PathSegmentKind.ANY) {
            return Coverage.ALL;
        }
        if (endpoint.kind() == PathSegmentKind.ANY) {
            return matcher.kind() == PathSegmentKind.UNKNOWN ? Coverage.UNKNOWN : Coverage.PARTIAL;
        }
        if (matcher.kind() == PathSegmentKind.UNKNOWN || endpoint.kind() == PathSegmentKind.UNKNOWN) {
            return Coverage.UNKNOWN;
        }
        if (endpoint.kind() == PathSegmentKind.LITERAL) {
            return matchesSegment(matcher, endpoint.value()) ? Coverage.ALL : Coverage.NONE;
        }
        if (matcher.kind() == PathSegmentKind.LITERAL) {
            return matchesSegment(endpoint, matcher.value()) ? Coverage.PARTIAL : Coverage.NONE;
        }
        if (matcher.kind() == PathSegmentKind.GLOB && endpoint.kind() == PathSegmentKind.GLOB) {
            if (matcher.value().equals(endpoint.value())) {
                return Coverage.ALL;
            }
            if (globPatternsDisjoint(matcher, endpoint)) {
                return Coverage.NONE;
            }
            if (globSubset(endpoint, matcher)) {
                return Coverage.ALL;
            }
            if (globSubset(matcher, endpoint)) {
                return Coverage.PARTIAL;
            }
            return Coverage.PARTIAL;
        }
        return Coverage.UNKNOWN;
    }

    private boolean matchesSegment(PathSegment pattern, String value) {
        return switch (pattern.kind()) {
            case ANY -> true;
            case LITERAL -> pattern.value().equals(value);
            case GLOB -> value.length() >= pattern.prefix().length() + pattern.suffix().length()
                    && value.startsWith(pattern.prefix()) && value.endsWith(pattern.suffix());
            case UNKNOWN -> false;
        };
    }

    private boolean globPatternsDisjoint(PathSegment first, PathSegment second) {
        boolean prefixesOverlap = first.prefix().startsWith(second.prefix())
                || second.prefix().startsWith(first.prefix());
        boolean suffixesOverlap = first.suffix().endsWith(second.suffix())
                || second.suffix().endsWith(first.suffix());
        return !prefixesOverlap || !suffixesOverlap;
    }

    private boolean globSubset(PathSegment subset, PathSegment superset) {
        return subset.prefix().startsWith(superset.prefix()) && subset.suffix().endsWith(superset.suffix());
    }

    private Coverage combinePathCoverage(Coverage first, Coverage second) {
        if (first == Coverage.NONE || second == Coverage.NONE) {
            return Coverage.NONE;
        }
        if (first == Coverage.UNKNOWN || second == Coverage.UNKNOWN) {
            return Coverage.UNKNOWN;
        }
        if (first == Coverage.PARTIAL || second == Coverage.PARTIAL) {
            return Coverage.PARTIAL;
        }
        return Coverage.ALL;
    }

    private Coverage combine(Coverage first, Coverage second) {
        if (first == Coverage.NONE || second == Coverage.NONE) {
            return Coverage.NONE;
        }
        if (first == Coverage.ALL && second == Coverage.ALL) {
            return Coverage.ALL;
        }
        if (first == Coverage.UNKNOWN || second == Coverage.UNKNOWN) {
            return Coverage.UNKNOWN;
        }
        return Coverage.PARTIAL;
    }

    private Coverage invert(Coverage value) {
        return switch (value) {
            case ALL -> Coverage.NONE;
            case NONE -> Coverage.ALL;
            case PARTIAL, UNKNOWN -> Coverage.UNKNOWN;
        };
    }

    private Relation relation(String serviceId, Fact endpoint, Fact chain) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.MATCHER_TYPE, chain.attributes().get(MapInBootConstants.FactAttribute.MATCHER_TYPE));
        attributes.put(MapInBootConstants.FactAttribute.MATCHER_CONDITION, chain.attributes().get(MapInBootConstants.FactAttribute.MATCHER_CONDITION));
        attributes.put(MapInBootConstants.FactAttribute.CHAIN_KEY, chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY));
        attributes.put(MapInBootConstants.FactAttribute.CHAIN_ORDER, chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER));
        Map<String, String> identity = Map.of(
                MapInBootConstants.FactAttribute.MATCHER_TYPE, attributes.get(MapInBootConstants.FactAttribute.MATCHER_TYPE),
                MapInBootConstants.FactAttribute.MATCHER_CONDITION, attributes.get(MapInBootConstants.FactAttribute.MATCHER_CONDITION),
                MapInBootConstants.FactAttribute.CHAIN_KEY, attributes.get(MapInBootConstants.FactAttribute.CHAIN_KEY),
                MapInBootConstants.FactAttribute.CHAIN_ORDER, attributes.get(MapInBootConstants.FactAttribute.CHAIN_ORDER));
        String sourceId = idGenerator.generate(serviceId, NodeType.ENDPOINT, endpoint.subjectKey());
        String targetId = idGenerator.generate(serviceId, NodeType.SECURITY_CHAIN, chain.subjectKey());
        String id = idGenerator.generateEdge(sourceId, targetId, EdgeType.MATCHED_BY, identity);
        Set<String> evidenceIds = new TreeSet<>();
        evidenceIds.addAll(endpoint.evidenceIds());
        evidenceIds.addAll(chain.evidenceIds());
        return new Relation(id, endpoint.subjectKey(), chain.subjectKey(), EdgeType.MATCHED_BY,
                attributes, Confidence.CONFIRMED, List.copyOf(evidenceIds));
    }

    private Relation securedBy(String serviceId, Fact endpoint, Fact policy) {
        return securedBy(serviceId, endpoint, policy, List.of());
    }

    private Relation securedBy(String serviceId, Fact endpoint, Fact policy, List<String> additionalEvidence) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.RelationAttribute.SECURITY_KIND, MapInBootConstants.RelationSecurityKind.AUTHORIZATION);
        attributes.put(MapInBootConstants.FactAttribute.POLICY_SOURCE, "URL");
        attributes.put(MapInBootConstants.FactAttribute.CHAIN_KEY, policy.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY));
        attributes.put(MapInBootConstants.FactAttribute.CHAIN_ORDER, policy.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER));
        attributes.put(MapInBootConstants.FactAttribute.POLICY_ORDER, policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_ORDER));
        attributes.put(MapInBootConstants.FactAttribute.POLICY_KIND, policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND));
        attributes.put(MapInBootConstants.FactAttribute.POLICY_MATCHER_TYPE, policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_MATCHER_TYPE));
        if (policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_MATCHER_CONDITION) != null) {
            attributes.put(MapInBootConstants.FactAttribute.POLICY_MATCHER_CONDITION, policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_MATCHER_CONDITION));
        }
        if (policy.attributes().get(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY) != null) {
            attributes.put(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY, policy.attributes().get(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY));
        }
        if (policy.attributes().get(MapInBootConstants.FactAttribute.AUTHORITY_OPERATOR) != null) {
            attributes.put(MapInBootConstants.FactAttribute.AUTHORITY_OPERATOR, policy.attributes().get(MapInBootConstants.FactAttribute.AUTHORITY_OPERATOR));
        }
        String handler = endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
        String sourceId = idGenerator.generate(serviceId, NodeType.HANDLER, handler);
        String targetId = idGenerator.generate(serviceId, NodeType.AUTHORIZATION, policy.subjectKey());
        Map<String, String> identity = new TreeMap<>();
        identity.put(MapInBootConstants.RelationAttribute.SECURITY_KIND, MapInBootConstants.RelationSecurityKind.AUTHORIZATION);
        identity.put(MapInBootConstants.FactAttribute.POLICY_SOURCE, "URL");
        if (policy.attributes().get(MapInBootConstants.FactAttribute.AUTHORITY_OPERATOR) != null) {
            identity.put(MapInBootConstants.FactAttribute.AUTHORITY_OPERATOR, policy.attributes().get(MapInBootConstants.FactAttribute.AUTHORITY_OPERATOR));
        }
        String id = idGenerator.generateEdge(sourceId, targetId, EdgeType.SECURED_BY, identity);
        Set<String> evidenceIds = new TreeSet<>();
        evidenceIds.addAll(endpoint.evidenceIds());
        evidenceIds.addAll(policy.evidenceIds());
        evidenceIds.addAll(additionalEvidence);
        return new Relation(id, handler, policy.subjectKey(), EdgeType.SECURED_BY,
                attributes, Confidence.CONFIRMED, List.copyOf(evidenceIds));
    }

    private RelationAggregation aggregateSecuredBy(
            List<Relation> relations,
            List<AdapterDiagnostic> diagnostics
    ) {
        List<Relation> aggregated = new ArrayList<>();
        Map<String, Integer> securedByPositions = new TreeMap<>();
        Set<String> conflictingIds = new TreeSet<>();
        boolean partial = false;
        for (Relation relation : relations) {
            if (relation.type() != EdgeType.SECURED_BY) {
                aggregated.add(relation);
                continue;
            }

            if (conflictingIds.contains(relation.id())) {
                continue;
            }

            Integer position = securedByPositions.get(relation.id());
            if (position == null) {
                securedByPositions.put(relation.id(), aggregated.size());
                aggregated.add(relation);
                continue;
            }

            Relation existing = aggregated.get(position);
            if (!sameSecuredByStructure(existing, relation)) {
                partial = true;
                conflictingIds.add(relation.id());
                aggregated.set(position, null);
                diagnostics.add(diagnostic("SECURED_BY 구조 불일치로 병합 불가: " + relation.id()));
                continue;
            }
            aggregated.set(position, mergeRelationEvidence(existing, relation));
        }
        return new RelationAggregation(aggregated.stream().filter(Objects::nonNull).toList(), partial);
    }

    private boolean sameSecuredByStructure(Relation first, Relation second) {
        return Objects.equals(first.sourceKey(), second.sourceKey())
                && Objects.equals(first.targetKey(), second.targetKey())
                && first.type() == second.type()
                && Objects.equals(first.attributes(), second.attributes())
                && first.confidence() == second.confidence();
    }

    private Relation mergeRelationEvidence(Relation first, Relation second) {
        Set<String> evidenceIds = new TreeSet<>(first.evidenceIds());
        evidenceIds.addAll(second.evidenceIds());
        return new Relation(first.id(), first.sourceKey(), first.targetKey(), first.type(),
                first.attributes(), first.confidence(), List.copyOf(evidenceIds));
    }

    private AnalysisResult unknown(String summary) {
        return result(List.of(), AnalysisStatus.UNKNOWN, List.of(diagnostic(summary)));
    }

    private AnalysisResult result(List<Relation> relations, AnalysisStatus status, List<AdapterDiagnostic> diagnostics) {
        return new AnalysisResult(id(), relations, List.of(), status, diagnostics);
    }

    private AdapterDiagnostic diagnostic(String summary) {
        return new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, summary);
    }

    private boolean isHttpMethod(String value) {
        return Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE", "CONNECT").contains(value);
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    // Finding Rule 공통 Chain·URL 정책 적용 범위 판정
    public static String chainCoverage(Fact endpoint, Fact chain) {
        EndpointChainMatchingAnalysisAdapter adapter = new EndpointChainMatchingAnalysisAdapter();
        EndpointRequest request = adapter.endpointRequest(endpoint);
        return request == null ? Coverage.UNKNOWN.name() : adapter.coverage(adapter.matcher(chain), request).name();
    }

    // Finding Rule 공통 URL 정책 적용 범위 판정
    public static String policyCoverage(Fact endpoint, Fact policy) {
        EndpointChainMatchingAnalysisAdapter adapter = new EndpointChainMatchingAnalysisAdapter();
        EndpointRequest request = adapter.endpointRequest(endpoint);
        return request == null ? Coverage.UNKNOWN.name() : adapter.coverage(adapter.policyMatcher(policy), request).name();
    }

    private enum Coverage {
        ALL,
        NONE,
        PARTIAL,
        UNKNOWN
    }

    private enum PathSegmentKind {
        LITERAL,
        ANY,
        GLOB,
        UNKNOWN
    }

    private record PathShape(List<PathSegment> segments, boolean catchAll) {
    }

    private record PathSegment(PathSegmentKind kind, String value, String prefix, String suffix) {
    }

    private record EndpointRequest(String method, String path, String mvcPathPatternSettings) {
    }

    private record ChainFact(Fact fact, String proxyBeanName, int order, MatcherExpression matcher) {
    }

    private record PolicyFact(Fact fact, String proxyBeanName, int chainOrder, int order) {
    }

    private record PolicyCollection(
            Map<String, List<PolicyFact>> byChainKey,
            Set<String> incompleteChainKeys,
            boolean partial
    ) {
        private PolicyCollection(Map<String, List<PolicyFact>> byChainKey, boolean partial) {
            this(byChainKey, Set.of(), partial);
        }
    }

    private record PolicySelection(Coverage coverage, PolicyFact policy, List<String> additionalEvidenceIds) {
        private PolicySelection(Coverage coverage, PolicyFact policy) {
            this(coverage, policy, List.of());
        }
    }

    private record RelationAggregation(List<Relation> relations, boolean partial) {
    }

    private record MatcherExpression(
            String type,
            String method,
            String path,
            List<MatcherExpression> children,
            boolean valid
    ) {
        private static MatcherExpression invalid() {
            return new MatcherExpression("UNKNOWN", null, null, List.of(), false);
        }
    }
}
