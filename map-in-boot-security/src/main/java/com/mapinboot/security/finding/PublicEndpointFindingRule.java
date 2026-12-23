package com.mapinboot.security.finding;

import com.mapinboot.security.common.SecurityConstants;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.finding.Finding;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

// 실제 공개 URL 정책과 독립적인 접근제어 근거의 결합 점검
final class PublicEndpointFindingRule {
    private static final String RULE_ID = "PUBLIC_ENDPOINT";
    private static final Set<String> EFFECTIVE_METHOD_ANNOTATIONS = Set.of("PRE_AUTHORIZE", "SECURED", "ROLES_ALLOWED");
    private static final Set<String> EFFECTIVE_METHOD_EXPRESSIONS = Set.of("HAS_AUTHORITY", "HAS_ROLE", "SECURED", "ROLES_ALLOWED");

    private final FindingIdGenerator idGenerator = new FindingIdGenerator();

    List<Finding> evaluate(AnalysisReport report) {
        if (!ready(report)) {
            return List.of();
        }
        Map<String, Fact> chains = FindingData.factsBySubject(report, MapInBootConstants.FactType.SECURITY_CHAIN);
        List<Fact> policies = report.collectionReport().facts().stream()
                .filter(fact -> MapInBootConstants.FactType.URL_AUTHORIZATION.equals(fact.type()))
                .toList();
        List<Finding> findings = new ArrayList<>();
        for (Fact endpoint : FindingData.facts(report, MapInBootConstants.FactType.ENDPOINT_MAPPING)) {
            Relation matchedBy = matchedBy(report, endpoint);
            Fact chain = matchedBy == null ? null : chains.get(matchedBy.targetKey());
            if (!matchesChain(matchedBy, chain, endpoint)) {
                continue;
            }
            Fact policy = ChainOrderFindingRule.firstApplicablePolicy(endpoint, chain, policies);
            if (policy == null || !"PERMIT_ALL".equals(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND))
                    || !matchesPolicy(chain, policy)) {
                continue;
            }
            if (hasEffectiveMethodProtection(report, endpoint)) {
                continue;
            }
            Relation securedBy = securedBy(report, endpoint, chain, policy);
            List<AccessControlRequirement> requirements = AccessControlRequirement.forEndpoint(report, endpoint);
            List<ProtectedPeer> protectedPeers = protectedPeers(report, endpoint, chains, policies);
            // PERMIT_ALL 단독 근거로 Finding을 만들지 않고 동일 Controller의 비교 근거도 요구
            if (securedBy == null || (requirements.isEmpty() && protectedPeers.isEmpty())) {
                continue;
            }
            Set<String> evidenceIds = evidence(endpoint, chain, policy, matchedBy, securedBy, requirements);
            protectedPeers.forEach(peer -> evidenceIds.addAll(peer.evidenceIds()));
            if (!hasRequiredEvidence(report, evidenceIds, endpoint, chain, policy, matchedBy, securedBy, requirements)
                    || !hasRequiredPeerEvidence(report, protectedPeers, requirements.isEmpty())) {
                continue;
            }
            String explanation = requirements.isEmpty()
                    ? endpoint.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD) + " " + endpoint.attributes().get(MapInBootConstants.FactAttribute.PATH)
                            + "에 실제 적용된 PERMIT_ALL 정책이 확인됐습니다. 같은 Controller의 유사 경로 "
                            + "" + protectedPeers.size() + "개 유사 경로에는 인증 또는 권한 정책이 적용되어 있어 접근 범위 불일치 검토가 필요합니다. "
                            + "해당 Endpoint의 공개 의도와 반환 데이터 민감도는 자동 분석만으로 확정되지 않았습니다."
                    : endpoint.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD) + " " + endpoint.attributes().get(MapInBootConstants.FactAttribute.PATH)
                            + " Endpoint에 실제 적용된 URL 정책이 PERMIT_ALL입니다. 확인된 객체 인가 근거가 있으나 URL 공개의 부적절성은 현재 Runtime 근거만으로 확정되지 않았습니다.";
            findings.add(new Finding(
                    idGenerator.generate(RULE_ID, List.of(endpoint.subjectKey(), chain.subjectKey(), policy.subjectKey())),
                    RULE_ID,
                    "민감 Endpoint에 공개 URL 정책 적용",
                    explanation,
                    Confidence.LIKELY,
                    List.of(),
                    List.of(),
                    List.copyOf(evidenceIds),
                    "해당 Endpoint의 공개 정책이 의도된 것인지와 Controller 또는 Service의 실제 인증·인가 요구를 확인하고, 필요하면 URL Authorization 정책을 조정하세요."));
        }
        return findings.stream().sorted(Comparator.comparing(Finding::id)).toList();
    }

    // 직접 Endpoint Handler에 적용된 Method Security 근거 확인
    private boolean hasEffectiveMethodProtection(AnalysisReport report, Fact endpoint) {
        String handler = endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
        if (!hasText(handler)) {
            return false;
        }
        Set<String> availableEvidence = report.evidence().stream()
                .map(Evidence::id)
                .collect(java.util.stream.Collectors.toSet());
        for (Relation relation : report.relations()) {
            if (relation.type() != EdgeType.SECURED_BY || relation.confidence() != Confidence.CONFIRMED
                    || !handler.equals(relation.sourceKey())
                    || !MapInBootConstants.RelationSecurityKind.AUTHORIZATION.equals(
                            relation.attributes().get(MapInBootConstants.RelationAttribute.SECURITY_KIND))
                    || !"METHOD".equals(relation.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE))
                    || !"DIRECT_HANDLER".equals(relation.attributes().get(SecurityConstants.RelationAttribute.INVOCATION_KIND))
                    || !"CONFIRMED".equals(relation.attributes().get(SecurityConstants.RelationAttribute.PROXY_APPLICABILITY))) {
                continue;
            }
            List<Fact> methods = report.collectionReport().facts().stream()
                    .filter(fact -> MapInBootConstants.FactType.METHOD_AUTHORIZATION.equals(fact.type()))
                    .filter(fact -> relation.targetKey().equals(fact.subjectKey()))
                    .toList();
            if (methods.size() != 1) {
                continue;
            }
            Fact method = methods.get(0);
            String annotationType = method.attributes().get(MapInBootConstants.FactAttribute.ANNOTATION_TYPE);
            String expressionKind = method.attributes().get(MapInBootConstants.FactAttribute.EXPRESSION_KIND);
            if (!handler.equals(method.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                    || !"true".equalsIgnoreCase(method.attributes().get(SecurityConstants.FactAttribute.PROXY_DETECTED))
                    || !hasText(method.attributes().get(MapInBootConstants.FactAttribute.METHOD_SECURITY_INFRASTRUCTURE))
                    || !hasText(annotationType) || !EFFECTIVE_METHOD_ANNOTATIONS.contains(annotationType)
                    || !hasText(expressionKind) || !EFFECTIVE_METHOD_EXPRESSIONS.contains(expressionKind)
                    || !hasText(method.attributes().get(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY))
                    || endpoint.evidenceIds().isEmpty() || method.evidenceIds().isEmpty()
                    || relation.evidenceIds().isEmpty()
                    || !relation.evidenceIds().containsAll(endpoint.evidenceIds())
                    || !relation.evidenceIds().containsAll(method.evidenceIds())
                    || !availableEvidence.containsAll(relation.evidenceIds())) {
                continue;
            }
            return true;
        }
        return false;
    }

    private List<ProtectedPeer> protectedPeers(
            AnalysisReport report,
            Fact endpoint,
            Map<String, Fact> chains,
            List<Fact> policies
    ) {
        return FindingData.facts(report, MapInBootConstants.FactType.ENDPOINT_MAPPING).stream()
                .filter(candidate -> !candidate.subjectKey().equals(endpoint.subjectKey()))
                .filter(candidate -> sameController(endpoint, candidate))
                .filter(candidate -> sharesSpecificRoutePrefix(endpoint, candidate))
                .map(candidate -> protectedPeer(report, candidate, chains, policies))
                .filter(java.util.Objects::nonNull)
                .collect(java.util.stream.Collectors.collectingAndThen(
                        java.util.stream.Collectors.toMap(peer -> peer.endpoint().subjectKey(), peer -> peer,
                                (first, second) -> first, TreeMap::new), map -> List.copyOf(map.values())));
    }

    private ProtectedPeer protectedPeer(
            AnalysisReport report,
            Fact endpoint,
            Map<String, Fact> chains,
            List<Fact> policies
    ) {
        Relation matchedBy = matchedBy(report, endpoint);
        Fact chain = matchedBy == null ? null : chains.get(matchedBy.targetKey());
        if (!matchesChain(matchedBy, chain, endpoint)) {
            return null;
        }
        Fact policy = ChainOrderFindingRule.firstApplicablePolicy(endpoint, chain, policies);
        if (policy == null || !Set.of("AUTHENTICATED", "FULLY_AUTHENTICATED", "AUTHORITY_REQUIRED")
                .contains(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND)) || !matchesPolicy(chain, policy)) {
            return null;
        }
        Relation securedBy = securedBy(report, endpoint, chain, policy);
        if (securedBy == null) {
            return null;
        }
        return new ProtectedPeer(endpoint, chain, policy, matchedBy, securedBy);
    }

    private boolean sameController(Fact first, Fact second) {
        String firstHandler = first.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
        String secondHandler = second.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
        int firstMethod = firstHandler == null ? -1 : firstHandler.indexOf('#');
        int secondMethod = secondHandler == null ? -1 : secondHandler.indexOf('#');
        return firstMethod > 0 && secondMethod > 0
                && firstHandler.substring(0, firstMethod).equals(secondHandler.substring(0, secondMethod))
                && !firstHandler.equals(secondHandler);
    }

    private boolean sharesSpecificRoutePrefix(Fact first, Fact second) {
        String firstPath = first.attributes().get(MapInBootConstants.FactAttribute.PATH);
        String secondPath = second.attributes().get(MapInBootConstants.FactAttribute.PATH);
        if (!hasText(firstPath) || !hasText(secondPath)) {
            return false;
        }
        String[] firstSegments = firstPath.split("/");
        String[] secondSegments = secondPath.split("/");
        int shared = 0;
        for (int index = 1; index < Math.min(firstSegments.length, secondSegments.length); index++) {
            String firstSegment = firstSegments[index];
            String secondSegment = secondSegments[index];
            if (isVariable(firstSegment) || isVariable(secondSegment) || !firstSegment.equals(secondSegment)) {
                break;
            }
            shared++;
        }
        return shared >= 3;
    }

    private boolean isVariable(String segment) {
        return segment.startsWith("{") || segment.equals("*") || segment.equals("**");
    }

    private boolean hasRequiredPeerEvidence(
            AnalysisReport report,
            List<ProtectedPeer> peers,
            boolean required
    ) {
        if (!required) {
            return true;
        }
        if (peers.isEmpty()) {
            return false;
        }
        Set<String> available = report.evidence().stream().map(Evidence::id).collect(java.util.stream.Collectors.toSet());
        return peers.stream().allMatch(peer -> !peer.endpoint().evidenceIds().isEmpty()
                && !peer.chain().evidenceIds().isEmpty()
                && !peer.policy().evidenceIds().isEmpty()
                && !peer.matchedBy().evidenceIds().isEmpty()
                && !peer.securedBy().evidenceIds().isEmpty()
                && available.containsAll(peer.evidenceIds()));
    }

    private record ProtectedPeer(Fact endpoint, Fact chain, Fact policy, Relation matchedBy, Relation securedBy) {
        private Set<String> evidenceIds() {
            Set<String> ids = new TreeSet<>();
            ids.addAll(endpoint.evidenceIds());
            ids.addAll(chain.evidenceIds());
            ids.addAll(policy.evidenceIds());
            ids.addAll(matchedBy.evidenceIds());
            ids.addAll(securedBy.evidenceIds());
            return ids;
        }
    }

    boolean ready(AnalysisReport report) {
        return report != null && report.collectionReport() != null
                && report.collectionReport().statusByAdapter().get(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING) == AnalysisStatus.READY
                && report.collectionReport().statusByAdapter().get(SecurityConstants.AdapterId.SECURITY_CHAIN) == AnalysisStatus.READY
                && report.statusByAdapter().get(SecurityConstants.AdapterId.SECURITY_ENDPOINT_CHAIN_MATCHING) != null
                && report.statusByAdapter().get(SecurityConstants.AdapterId.SECURITY_ENDPOINT_CHAIN_MATCHING) != AnalysisStatus.UNKNOWN;
    }

    private Relation matchedBy(AnalysisReport report, Fact endpoint) {
        List<Relation> relations = report.relations().stream()
                .filter(relation -> relation.type() == EdgeType.MATCHED_BY)
                .filter(relation -> relation.confidence() == Confidence.CONFIRMED)
                .filter(relation -> endpoint.subjectKey().equals(relation.sourceKey()))
                .toList();
        return relations.size() == 1 ? relations.get(0) : null;
    }

    private boolean matchesChain(Relation relation, Fact chain, Fact endpoint) {
        return relation != null && chain != null
                && same(relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY))
                && same(relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER), chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER))
                && hasText(chain.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME))
                && !endpoint.evidenceIds().isEmpty() && !chain.evidenceIds().isEmpty()
                && relation.evidenceIds().containsAll(endpoint.evidenceIds())
                && relation.evidenceIds().containsAll(chain.evidenceIds());
    }

    private boolean matchesPolicy(Fact chain, Fact policy) {
        return "URL".equals(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE))
                && same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), policy.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY))
                && same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER), policy.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER))
                && same(chain.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME), policy.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME));
    }

    private Relation securedBy(AnalysisReport report, Fact endpoint, Fact chain, Fact policy) {
        List<Relation> relations = report.relations().stream()
                .filter(relation -> relation.type() == EdgeType.SECURED_BY)
                .filter(relation -> relation.confidence() == Confidence.CONFIRMED)
                .filter(relation -> endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER).equals(relation.sourceKey()))
                .filter(relation -> policy.subjectKey().equals(relation.targetKey()))
                .filter(relation -> MapInBootConstants.RelationSecurityKind.AUTHORIZATION.equals(
                        relation.attributes().get(MapInBootConstants.RelationAttribute.SECURITY_KIND)))
                .filter(relation -> "URL".equals(relation.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE)))
                .filter(relation -> same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY)))
                .filter(relation -> same(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_ORDER), relation.attributes().get(MapInBootConstants.FactAttribute.POLICY_ORDER)))
                .filter(relation -> relation.evidenceIds().containsAll(endpoint.evidenceIds()))
                .filter(relation -> relation.evidenceIds().containsAll(policy.evidenceIds()))
                .toList();
        return relations.size() == 1 ? relations.get(0) : null;
    }

    private Set<String> evidence(
            Fact endpoint,
            Fact chain,
            Fact policy,
            Relation matchedBy,
            Relation securedBy,
            List<AccessControlRequirement> requirements
    ) {
        Set<String> evidenceIds = new TreeSet<>();
        evidenceIds.addAll(endpoint.evidenceIds());
        evidenceIds.addAll(chain.evidenceIds());
        evidenceIds.addAll(policy.evidenceIds());
        evidenceIds.addAll(matchedBy.evidenceIds());
        evidenceIds.addAll(securedBy.evidenceIds());
        requirements.forEach(requirement -> {
            evidenceIds.addAll(requirement.fact().evidenceIds());
            evidenceIds.addAll(requirement.relation().evidenceIds());
        });
        return evidenceIds;
    }

    private boolean hasRequiredEvidence(
            AnalysisReport report,
            Set<String> evidenceIds,
            Fact endpoint,
            Fact chain,
            Fact policy,
            Relation matchedBy,
            Relation securedBy,
            List<AccessControlRequirement> requirements
    ) {
        if (evidenceIds.isEmpty() || endpoint.evidenceIds().isEmpty() || chain.evidenceIds().isEmpty()
                || policy.evidenceIds().isEmpty() || matchedBy.evidenceIds().isEmpty()
                || securedBy.evidenceIds().isEmpty() || requirements.stream().anyMatch(requirement ->
                requirement.fact().evidenceIds().isEmpty() || requirement.relation().evidenceIds().isEmpty())) {
            return false;
        }
        Set<String> available = report.evidence().stream().map(item -> item.id())
                .collect(java.util.stream.Collectors.toSet());
        return available.containsAll(evidenceIds);
    }

    private boolean same(String first, String second) {
        return hasText(first) && first.equals(second);
    }

    private boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
