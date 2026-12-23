package com.mapinboot.security.finding;

import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.finding.Finding;
import com.mapinboot.security.analyzer.EndpointChainMatchingAnalysisAdapter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

// 선행 PermitAll Chain에 가려진 후속 보호 Chain 판정
final class ChainOrderFindingRule {
    private static final String RULE_ID = "CHAIN_ORDER";

    private static final Set<String> STRONGER_POLICIES = Set.of(
            "AUTHENTICATED", "FULLY_AUTHENTICATED", "AUTHORITY_REQUIRED", "DENY_ALL");
    private final FindingIdGenerator idGenerator = new FindingIdGenerator();

    List<Finding> evaluate(AnalysisReport report) {
        if (!FindingData.chainAnalysisReady(report)) {
            return List.of();
        }
        Map<String, Fact> chains = FindingData.factsBySubject(report, MapInBootConstants.FactType.SECURITY_CHAIN);
        List<Fact> policies = report.collectionReport().facts().stream()
                .filter(fact -> MapInBootConstants.FactType.URL_AUTHORIZATION.equals(fact.type()))
                .toList();
        List<Finding> findings = new ArrayList<>();
        for (Fact endpoint : FindingData.facts(report, MapInBootConstants.FactType.ENDPOINT_MAPPING)) {
            Relation matchedBy = matchedBy(report, endpoint);
            if (matchedBy == null) {
                continue;
            }
            Fact selectedChain = chains.get(matchedBy.targetKey());
            Fact selectedPolicy = selectedPolicy(report, endpoint, selectedChain, policies);
            // 최초 적용 Chain이 PERMIT_ALL이고 연속 순서의 뒤 Chain에 보호 정책이 있을 때만 판정
            if (selectedChain == null || selectedPolicy == null
                    || !"PERMIT_ALL".equals(selectedPolicy.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND))) {
                continue;
            }
            List<AccessControlRequirement> requirements = AccessControlRequirement.forEndpoint(report, endpoint);
            List<Fact> laterChains = chains.values().stream()
                    .filter(laterChain -> laterChain(selectedChain, laterChain))
                    .sorted(Comparator.comparingInt(this::chainOrder).thenComparing(Fact::id))
                    .toList();
            for (Fact laterChain : laterChains) {
                if (!hasContinuousChainOrder(selectedChain, laterChain, chains.values())) {
                    break;
                }
                String coverage = EndpointChainMatchingAnalysisAdapter.chainCoverage(endpoint, laterChain);
                if ("NONE".equals(coverage)) {
                    continue;
                }
                if (!"ALL".equals(coverage)) {
                    break;
                }
                if (narrowPublicException(selectedChain, laterChain)) {
                    break;
                }
                Fact laterPolicy = firstApplicablePolicy(endpoint, laterChain, policies);
                if (laterPolicy != null && STRONGER_POLICIES.contains(laterPolicy.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND))) {
                    Finding finding = finding(report, endpoint, selectedChain, selectedPolicy,
                            laterChain, laterPolicy, requirements);
                    if (finding != null) {
                        findings.add(finding);
                    }
                }
                break;
            }
        }
        return findings.stream().sorted(Comparator.comparing(Finding::id)).toList();
    }

    // Endpoint 중첩이 아닌 Matcher 전체 범위의 엄격한 포함 증명
    private boolean narrowPublicException(Fact selectedChain, Fact laterChain) {
        Fact selectedScope = matcherEndpoint(selectedChain);
        Fact laterScope = matcherEndpoint(laterChain);
        if (selectedScope == null || laterScope == null) {
            return false;
        }
        String laterCoversSelected = EndpointChainMatchingAnalysisAdapter.chainCoverage(selectedScope, laterChain);
        String selectedCoversLater = EndpointChainMatchingAnalysisAdapter.chainCoverage(laterScope, selectedChain);
        return "ALL".equals(laterCoversSelected)
                && ("NONE".equals(selectedCoversLater) || "PARTIAL".equals(selectedCoversLater));
    }

    private Fact matcherEndpoint(Fact chain) {
        String matcherType = chain.attributes().get(MapInBootConstants.FactAttribute.MATCHER_TYPE);
        String condition = chain.attributes().get(MapInBootConstants.FactAttribute.MATCHER_CONDITION);
        String method = "ANY";
        String path = condition;
        if ("ANY".equals(matcherType) && "ANY".equals(condition)) {
            path = "/**";
        } else if ("METHOD_PATH".equals(matcherType)) {
            method = chain.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD);
            int separator = condition == null ? -1 : condition.indexOf(' ');
            if (separator > 0) {
                method = condition.substring(0, separator);
                path = condition.substring(separator + 1);
            }
        } else if (!"PATH".equals(matcherType)) {
            return null;
        }
        if (method == null || method.isBlank() || path == null || path.isBlank()) {
            return null;
        }
        return new Fact(
                "chain-scope-" + chain.id(),
                MapInBootConstants.FactType.ENDPOINT_MAPPING,
                "chain-scope|" + chain.subjectKey(),
                Map.of(
                        MapInBootConstants.FactAttribute.HTTP_METHOD, method,
                        MapInBootConstants.FactAttribute.PATH, path,
                        MapInBootConstants.FactAttribute.MVC_PATH_PATTERN_SETTINGS, "DEFAULT"),
                List.of());
    }

    private Finding finding(
            AnalysisReport report,
            Fact endpoint,
            Fact selectedChain,
            Fact selectedPolicy,
            Fact laterChain,
            Fact laterPolicy,
            List<AccessControlRequirement> requirements
    ) {
        Set<String> evidenceIds = new TreeSet<>();
        evidenceIds.addAll(endpoint.evidenceIds());
        evidenceIds.addAll(selectedChain.evidenceIds());
        evidenceIds.addAll(selectedPolicy.evidenceIds());
        evidenceIds.addAll(laterChain.evidenceIds());
        evidenceIds.addAll(laterPolicy.evidenceIds());
        requirements.forEach(requirement -> {
            evidenceIds.addAll(requirement.fact().evidenceIds());
            evidenceIds.addAll(requirement.relation().evidenceIds());
        });
        if (!hasRequiredEvidence(report, evidenceIds, endpoint, selectedChain, selectedPolicy,
                laterChain, laterPolicy, requirements)) {
            return null;
        }
        return new Finding(
                idGenerator.generate(RULE_ID, List.of(endpoint.subjectKey(), selectedChain.subjectKey(), laterChain.subjectKey(), laterPolicy.subjectKey())),
                RULE_ID,
                "SecurityFilterChain 순서 문제",
                endpoint.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD) + " " + endpoint.attributes().get(MapInBootConstants.FactAttribute.PATH)
                        + " Endpoint는 선행 Chain의 PERMIT_ALL 정책이 적용되어 후속 보호 Chain이 선택되지 않습니다.",
                requirements.isEmpty() ? Confidence.LIKELY : Confidence.CONFIRMED,
                List.of(),
                List.of(),
                List.copyOf(evidenceIds),
                "FilterChainProxy 등록 순서와 선행 Chain의 Matcher·URL 인가 정책을 점검하고, 후속 보호 Chain이 선택되지 않는 이유와 의도된 보호 요구를 대조하세요.");
    }

    private Relation matchedBy(AnalysisReport report, Fact endpoint) {
        List<Relation> relations = report.relations().stream()
                .filter(relation -> relation.type() == EdgeType.MATCHED_BY)
                .filter(relation -> endpoint.subjectKey().equals(relation.sourceKey()))
                .toList();
        return relations.size() == 1 ? relations.get(0) : null;
    }

    private Fact selectedPolicy(AnalysisReport report, Fact endpoint, Fact chain, List<Fact> policies) {
        if (chain == null) {
            return null;
        }
        List<Fact> selectedPolicies = report.relations().stream()
                .filter(relation -> relation.type() == EdgeType.SECURED_BY)
                .filter(relation -> "URL".equals(relation.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE)))
                .filter(relation -> chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY).equals(relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY)))
                .filter(relation -> endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER).equals(relation.sourceKey()))
                .filter(relation -> relation.evidenceIds().containsAll(endpoint.evidenceIds()))
                .map(Relation::targetKey)
                .distinct()
                .map(target -> policies.stream().filter(policy -> target.equals(policy.subjectKey())).findFirst().orElse(null))
                .filter(java.util.Objects::nonNull)
                .toList();
        return selectedPolicies.size() == 1 ? selectedPolicies.get(0) : null;
    }

    static Fact firstApplicablePolicy(Fact endpoint, Fact chain, List<Fact> policies) {
        List<Fact> chainPolicies = policies.stream()
                .filter(policy -> chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY).equals(policy.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY)))
                .sorted(Comparator.comparingInt(ChainOrderFindingRule::policyOrder).thenComparing(Fact::id))
                .toList();
        int expectedOrder = 1;
        for (Fact policy : chainPolicies) {
            if (policyOrder(policy) != expectedOrder++) {
                return null;
            }
            String coverage = EndpointChainMatchingAnalysisAdapter.policyCoverage(endpoint, policy);
            if ("ALL".equals(coverage)) {
                return policy;
            }
            if (!"NONE".equals(coverage)) {
                return null;
            }
        }
        return null;
    }

    private static int policyOrder(Fact policy) {
        try {
            return Integer.parseInt(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_ORDER));
        } catch (RuntimeException exception) {
            return Integer.MAX_VALUE;
        }
    }

    private int chainOrder(Fact chain) {
        try {
            return Integer.parseInt(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER));
        } catch (RuntimeException exception) {
            return Integer.MAX_VALUE;
        }
    }

    private boolean laterChain(Fact selected, Fact candidate) {
        if (!selected.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME).equals(candidate.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME))) {
            return false;
        }
        try {
            return Integer.parseInt(candidate.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER))
                    > Integer.parseInt(selected.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER));
        } catch (NumberFormatException exception) {
            return false;
        }
    }

    private boolean hasContinuousChainOrder(Fact selected, Fact candidate, java.util.Collection<Fact> chains) {
        int selectedOrder = chainOrder(selected);
        int candidateOrder = chainOrder(candidate);
        if (selectedOrder == Integer.MAX_VALUE || candidateOrder == Integer.MAX_VALUE) {
            return false;
        }
        for (int expectedOrder = selectedOrder + 1; expectedOrder < candidateOrder; expectedOrder++) {
            int requiredOrder = expectedOrder;
            boolean present = chains.stream().anyMatch(chain -> selected.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME)
                    .equals(chain.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME)) && chainOrder(chain) == requiredOrder);
            if (!present) {
                return false;
            }
        }
        return true;
    }

    private boolean hasRequiredEvidence(
            AnalysisReport report,
            Set<String> evidenceIds,
            Fact endpoint,
            Fact selectedChain,
            Fact selectedPolicy,
            Fact laterChain,
            Fact laterPolicy,
            List<AccessControlRequirement> requirements
    ) {
        if (evidenceIds.isEmpty() || endpoint.evidenceIds().isEmpty()
                || selectedChain.evidenceIds().isEmpty() || selectedPolicy.evidenceIds().isEmpty()
                || laterChain.evidenceIds().isEmpty() || laterPolicy.evidenceIds().isEmpty()
                || requirements.stream().anyMatch(requirement -> requirement.fact().evidenceIds().isEmpty()
                || requirement.relation().evidenceIds().isEmpty())) {
            return false;
        }
        Set<String> available = report.evidence().stream().map(item -> item.id()).collect(java.util.stream.Collectors.toSet());
        return available.containsAll(evidenceIds);
    }
}
