package com.mapinboot.security.finding;

import com.mapinboot.security.common.SecurityConstants;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.finding.Finding;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

// 실제 적용 Chain의 인증 Filter 순서와 제한된 코드 근거를 함께 평가
final class FilterOrderFindingRule {
    private static final String RULE_ID = "FILTER_ORDER";

    private final FindingIdGenerator idGenerator = new FindingIdGenerator();

    List<Finding> evaluate(AnalysisReport report) {
        return targets(report).stream()
                .map(this::finding)
                .sorted(Comparator.comparing(Finding::id))
                .toList();
    }

    // Finding과 Graph 참조가 공유하는 필터 순서 판정 대상 구성
    List<FilterOrderTarget> targets(AnalysisReport report) {
        if (!available(report)) {
            return List.of();
        }
        Map<String, Fact> chains = factsBySubject(report, MapInBootConstants.FactType.SECURITY_CHAIN);
        Map<String, Fact> filters = factsBySubject(report, MapInBootConstants.FactType.FILTER_REGISTRATION);
        Map<String, Evidence> evidenceById = evidenceById(report);
        List<FilterOrderTarget> targets = new ArrayList<>();
        for (Fact endpoint : FindingData.facts(report, MapInBootConstants.FactType.ENDPOINT_MAPPING)) {
            SelectedChain selected = selectedChain(report, endpoint, chains);
            if (selected == null) {
                continue;
            }
            List<RegisteredFilter> registered = registeredFilters(report, selected.chain(), filters);
            if (registered == null) {
                continue;
            }
            OrderIssue issue = orderIssue(registered, evidenceById);
            if (issue == null) {
                continue;
            }
            Set<String> evidenceIds = evidence(endpoint, selected, issue);
            if (!hasEvidence(evidenceById, evidenceIds)) {
                continue;
            }
            targets.add(new FilterOrderTarget(
                    endpoint,
                    selected.chain(),
                    selected.matchedBy(),
                    issue.guard().fact(),
                    issue.guard().relation(),
                    issue.provider().fact(),
                    issue.provider().relation(),
                    evidenceIds));
        }
        return List.copyOf(targets);
    }

    private boolean available(AnalysisReport report) {
        if (report == null || report.collectionReport() == null) {
            return false;
        }
        Map<String, AnalysisStatus> statuses = report.collectionReport().statusByAdapter();
        AnalysisStatus securityStatus = statuses.get(SecurityConstants.AdapterId.SECURITY_CHAIN);
        return statuses.get(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING) == AnalysisStatus.READY
                && (securityStatus == AnalysisStatus.READY || securityStatus == AnalysisStatus.PARTIAL);
    }

    private SelectedChain selectedChain(AnalysisReport report, Fact endpoint, Map<String, Fact> chains) {
        List<Relation> matched = report.relations().stream()
                .filter(relation -> relation.type() == EdgeType.MATCHED_BY)
                .filter(relation -> endpoint.subjectKey().equals(relation.sourceKey()))
                .toList();
        if (matched.size() != 1) {
            return null;
        }
        Relation relation = matched.get(0);
        if (relation.confidence() != Confidence.CONFIRMED
                || relation.evidenceIds().isEmpty()) {
            return null;
        }
        Fact chain = chains.get(relation.targetKey());
        if (chain == null || !same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY))
                || !same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER), relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER))) {
            return null;
        }
        return new SelectedChain(chain, relation);
    }

    private List<RegisteredFilter> registeredFilters(
            AnalysisReport report,
            Fact chain,
            Map<String, Fact> filters
    ) {
        List<Fact> chainFilters = filters.values().stream()
                .filter(filter -> MapInBootConstants.RegistrationKind.SECURITY.equals(
                        filter.attributes().get(MapInBootConstants.FactAttribute.REGISTRATION_KIND)))
                .filter(filter -> same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), filter.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY)))
                .filter(filter -> same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER), filter.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER)))
                .filter(filter -> same(chain.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME), filter.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME)))
                .sorted(Comparator.comparingInt(this::filterOrder).thenComparing(Fact::subjectKey))
                .toList();
        List<Relation> relations = report.relations().stream()
                .filter(relation -> relation.type() == EdgeType.FILTERED_BY)
                .filter(relation -> chain.subjectKey().equals(relation.sourceKey()))
                .filter(relation -> relation.confidence() == Confidence.CONFIRMED)
                .toList();
        if (relations.size() != chainFilters.size() || chainFilters.isEmpty()) {
            return chainFilters.isEmpty() ? List.of() : null;
        }

        Set<Integer> orders = new HashSet<>();
        Map<String, Relation> relationByFilter = new HashMap<>();
        for (Relation relation : relations) {
            if (relation.evidenceIds().isEmpty() || relationByFilter.putIfAbsent(relation.targetKey(), relation) != null) {
                return null;
            }
        }
        List<RegisteredFilter> result = new ArrayList<>();
        for (Fact filter : chainFilters) {
            int order = filterOrder(filter);
            if (order < 1 || !orders.add(order)) {
                return null;
            }
            Relation relation = relationByFilter.get(filter.subjectKey());
            if (relation == null || !matches(filter, chain, relation)) {
                return null;
            }
            result.add(new RegisteredFilter(filter, relation));
        }
        return result;
    }

    private boolean matches(Fact filter, Fact chain, Relation relation) {
        return MapInBootConstants.RegistrationKind.SECURITY.equals(
                relation.attributes().get(MapInBootConstants.FactAttribute.REGISTRATION_KIND))
                && same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY))
                && same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER), relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER))
                && same(chain.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME), relation.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME))
                && same(filter.attributes().get(MapInBootConstants.FactAttribute.FILTER_CLASS), relation.attributes().get(MapInBootConstants.FactAttribute.FILTER_CLASS))
                && same(filter.attributes().get(MapInBootConstants.FactAttribute.FILTER_ORDER), relation.attributes().get(MapInBootConstants.FactAttribute.FILTER_ORDER));
    }

    private OrderIssue orderIssue(List<RegisteredFilter> filters, Map<String, Evidence> evidenceById) {
        // 가장 이른 인증 제공자보다 앞서 실행되는 코드 근거 확인 Guard만 순서 오류 후보
        RegisteredFilter provider = filters.stream()
                .filter(this::authenticationProvider)
                .min(Comparator.comparingInt(item -> filterOrder(item.fact())))
                .orElse(null);
        if (provider == null) {
            return null;
        }
        return filters.stream()
                .filter(item -> authenticationGuard(item.fact(), evidenceById))
                .filter(item -> filterOrder(item.fact()) < filterOrder(provider.fact()))
                .findFirst()
                .map(guard -> new OrderIssue(guard, provider))
                .orElse(null);
    }

    private boolean authenticationProvider(RegisteredFilter registered) {
        Fact filter = registered.fact();
        return "AUTHENTICATION_PROVIDER".equals(filter.attributes().get(SecurityConstants.FactAttribute.FILTER_ROLE))
                || SecurityConstants.BytecodeType.BEARER_TOKEN_AUTH_FILTER.replace('/', '.')
                        .equals(filter.attributes().get(MapInBootConstants.FactAttribute.FILTER_CLASS));
    }

    private boolean authenticationGuard(Fact filter, Map<String, Evidence> evidenceById) {
        if (!"AUTHENTICATION_GUARD".equals(filter.attributes().get(SecurityConstants.FactAttribute.CODE_PATTERN))
                || !"SECURITY_CONTEXT_AUTHENTICATION".equals(filter.attributes().get(SecurityConstants.FactAttribute.AUTH_DATA))
                || !"JWT_AUTHENTICATION".equals(filter.attributes().get(SecurityConstants.FactAttribute.AUTH_TYPE))
                || !"IS_AUTHENTICATED".equals(filter.attributes().get(SecurityConstants.FactAttribute.AUTH_CHECK))
                || !"HTTP_401".equals(filter.attributes().get(SecurityConstants.FactAttribute.UNAUTHENTICATED_ACTION))
                || !"AFTER_AUTHENTICATION".equals(filter.attributes().get(SecurityConstants.FactAttribute.FILTER_CHAIN_CONTINUATION))) {
            return false;
        }
        return filter.evidenceIds().stream()
                .map(evidenceById::get)
                .anyMatch(evidence -> evidence != null && evidence.source() == EvidenceSource.CODE_PATTERN);
    }

    private Set<String> evidence(Fact endpoint, SelectedChain selected, OrderIssue issue) {
        Set<String> evidenceIds = new TreeSet<>();
        evidenceIds.addAll(endpoint.evidenceIds());
        evidenceIds.addAll(selected.chain().evidenceIds());
        evidenceIds.addAll(selected.matchedBy().evidenceIds());
        evidenceIds.addAll(issue.guard().fact().evidenceIds());
        evidenceIds.addAll(issue.guard().relation().evidenceIds());
        evidenceIds.addAll(issue.provider().fact().evidenceIds());
        evidenceIds.addAll(issue.provider().relation().evidenceIds());
        return evidenceIds;
    }

    private Finding finding(FilterOrderTarget target) {
        Fact endpoint = target.endpoint();
        Fact chain = target.chain();
        Fact guard = target.guard();
        Fact provider = target.provider();
        String path = endpoint.attributes().get(MapInBootConstants.FactAttribute.PATH);
        String httpMethod = endpoint.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD);
        return new Finding(
                idGenerator.generate(RULE_ID, List.of(
                        endpoint.subjectKey(), chain.subjectKey(),
                        guard.subjectKey(), provider.subjectKey())),
                RULE_ID,
                "인증 필터 처리 순서 오류",
                httpMethod + " " + path + " Endpoint에서 인증정보를 요구하고 미인증 요청을 거부하는 Filter("
                        + guard.attributes().get(MapInBootConstants.FactAttribute.FILTER_CLASS) + ", order="
                        + guard.attributes().get(MapInBootConstants.FactAttribute.FILTER_ORDER) + ")가 인증 제공 Filter("
                        + provider.attributes().get(MapInBootConstants.FactAttribute.FILTER_CLASS) + ", order="
                        + provider.attributes().get(MapInBootConstants.FactAttribute.FILTER_ORDER) + ")보다 먼저 등록됨",
                Confidence.LIKELY,
                List.of(),
                List.of(),
                List.copyOf(target.evidenceIds()),
                "실제 적용 Chain의 Filter 순서와 인증정보 의존성·미인증 거부 코드를 함께 확인하고, 유효한 인증 요청이 인증 전에 거부될 수 있는지 검증할 것");
    }

    private Map<String, Fact> factsBySubject(AnalysisReport report, String type) {
        Map<String, Fact> result = new HashMap<>();
        Set<String> duplicates = new HashSet<>();
        for (Fact fact : FindingData.facts(report, type)) {
            if (duplicates.contains(fact.subjectKey())) {
                continue;
            }
            if (result.putIfAbsent(fact.subjectKey(), fact) != null) {
                result.remove(fact.subjectKey());
                duplicates.add(fact.subjectKey());
            }
        }
        return result;
    }

    private Map<String, Evidence> evidenceById(AnalysisReport report) {
        Map<String, Evidence> result = new HashMap<>();
        for (Evidence evidence : report.evidence()) {
            result.putIfAbsent(evidence.id(), evidence);
        }
        return result;
    }

    private boolean hasEvidence(Map<String, Evidence> available, Set<String> required) {
        return !required.isEmpty() && available.keySet().containsAll(required);
    }

    private int filterOrder(Fact filter) {
        try {
            return Integer.parseInt(filter.attributes().get(MapInBootConstants.FactAttribute.FILTER_ORDER));
        } catch (RuntimeException exception) {
            return Integer.MAX_VALUE;
        }
    }

    private boolean same(String first, String second) {
        return first != null && !first.isBlank() && first.equals(second);
    }

    private record SelectedChain(Fact chain, Relation matchedBy) {
    }

    private record RegisteredFilter(Fact fact, Relation relation) {
    }

    private record OrderIssue(RegisteredFilter guard, RegisteredFilter provider) {
    }

    record FilterOrderTarget(
            Fact endpoint,
            Fact chain,
            Relation matchedBy,
            Fact guard,
            Relation guardRelation,
            Fact provider,
            Relation providerRelation,
            Set<String> evidenceIds
    ) {
        FilterOrderTarget {
            evidenceIds = Set.copyOf(evidenceIds);
        }
    }
}
