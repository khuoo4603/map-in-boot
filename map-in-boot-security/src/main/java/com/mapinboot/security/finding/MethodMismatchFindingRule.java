package com.mapinboot.security.finding;

import com.mapinboot.security.common.SecurityConstants;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.finding.Finding;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

// URL 정책과 실제로 확인된 Method Security 보호 차이 평가
final class MethodMismatchFindingRule {
    private static final String RULE_ID = "METHOD_MISMATCH";

    private static final Set<String> URL_POLICIES = Set.of("PERMIT_ALL", "AUTHENTICATED");
    private static final Set<String> METHOD_EXPRESSIONS = Set.of("HAS_AUTHORITY", "HAS_ROLE");
    private static final Set<String> METHOD_ANNOTATIONS = Set.of("PRE_AUTHORIZE");

    private final FindingIdGenerator idGenerator = new FindingIdGenerator();

    List<Finding> evaluate(AnalysisReport report) {
        if (!ready(report)) {
            return List.of();
        }
        Map<String, Fact> chains = factsBySubject(report, MapInBootConstants.FactType.SECURITY_CHAIN);
        Map<String, Fact> methods = factsBySubject(report, MapInBootConstants.FactType.METHOD_AUTHORIZATION);
        List<Fact> policies = FindingData.facts(report, MapInBootConstants.FactType.URL_AUTHORIZATION);
        Set<String> availableEvidence = evidenceIds(report.evidence());
        Map<String, Finding> findings = new LinkedHashMap<>();

        for (Fact endpoint : FindingData.facts(report, MapInBootConstants.FactType.ENDPOINT_MAPPING)) {
            UrlProtection url = urlProtection(report, endpoint, chains, policies);
            if (url == null || !hasEvidence(availableEvidence, url.evidenceIds())) {
                continue;
            }
            for (Relation methodRelation : methodRelations(report, endpoint)) {
                Fact method = methods.get(methodRelation.targetKey());
                if (method == null || !supportedMethod(method)
                        || !hasEvidence(availableEvidence, methodEvidence(method, methodRelation))) {
                    continue;
                }
                if (!structuredBypass(report, endpoint, method, methodRelation)) {
                    continue;
                }
                Finding finding = finding(endpoint, url, method, methodRelation);
                findings.putIfAbsent(finding.id(), finding);
            }
        }
        return findings.values().stream()
                .sorted(Comparator.comparing(Finding::id))
                .toList();
    }

    private boolean ready(AnalysisReport report) {
        // 필수 입력의 UNKNOWN은 제외하되 PARTIAL에서 확인된 결과는 개별 비교 허용
        if (report == null || report.collectionReport() == null) {
            return false;
        }
        Map<String, AnalysisStatus> collection = report.collectionReport().statusByAdapter();
        Map<String, AnalysisStatus> analysis = report.statusByAdapter();
        return collection.get(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING) == AnalysisStatus.READY
                && collection.get(SecurityConstants.AdapterId.SECURITY_CHAIN) == AnalysisStatus.READY
                && collection.get(SecurityConstants.AdapterId.SECURITY_METHOD_AUTHORIZATION) != null
                && collection.get(SecurityConstants.AdapterId.SECURITY_METHOD_AUTHORIZATION) != AnalysisStatus.UNKNOWN
                && analysis.get(SecurityConstants.AdapterId.SECURITY_ENDPOINT_CHAIN_MATCHING) != null
                && analysis.get(SecurityConstants.AdapterId.SECURITY_ENDPOINT_CHAIN_MATCHING) != AnalysisStatus.UNKNOWN
                && analysis.get(SecurityConstants.AdapterId.SECURITY_METHOD_AUTHORIZATION_ANALYSIS) != null
                && analysis.get(SecurityConstants.AdapterId.SECURITY_METHOD_AUTHORIZATION_ANALYSIS) != AnalysisStatus.UNKNOWN;
    }

    private UrlProtection urlProtection(
            AnalysisReport report,
            Fact endpoint,
            Map<String, Fact> chains,
            List<Fact> policies
    ) {
        List<Relation> matched = report.relations().stream()
                .filter(relation -> relation.type() == EdgeType.MATCHED_BY)
                .filter(relation -> relation.confidence() == Confidence.CONFIRMED)
                .filter(relation -> endpoint.subjectKey().equals(relation.sourceKey()))
                .toList();
        if (matched.size() != 1) {
            return null;
        }
        Relation matchedBy = matched.get(0);
        Fact chain = chains.get(matchedBy.targetKey());
        if (chain == null || !same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), matchedBy.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY))
                || !same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER), matchedBy.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER))
                || endpoint.evidenceIds().isEmpty() || chain.evidenceIds().isEmpty()
                || matchedBy.evidenceIds().isEmpty()
                || !matchedBy.evidenceIds().containsAll(endpoint.evidenceIds())
                || !matchedBy.evidenceIds().containsAll(chain.evidenceIds())) {
            return null;
        }
        List<Relation> secured = report.relations().stream()
                .filter(relation -> relation.type() == EdgeType.SECURED_BY)
                .filter(relation -> relation.confidence() == Confidence.CONFIRMED)
                .filter(relation -> MapInBootConstants.RelationSecurityKind.AUTHORIZATION.equals(
                        relation.attributes().get(MapInBootConstants.RelationAttribute.SECURITY_KIND)))
                .filter(relation -> "URL".equals(relation.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE)))
                .filter(relation -> endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER).equals(relation.sourceKey()))
                .filter(relation -> same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY)))
                .filter(relation -> same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER), relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER)))
                .toList();
        if (secured.size() != 1) {
            return null;
        }
        Relation securedBy = secured.get(0);
        Fact policy = policies.stream()
                .filter(candidate -> candidate.subjectKey().equals(securedBy.targetKey()))
                .findFirst()
                .orElse(null);
        if (policy == null || !URL_POLICIES.contains(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND))
                || !"URL".equals(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE))
                || !same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY), policy.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY))
                || !same(chain.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER), policy.attributes().get(MapInBootConstants.FactAttribute.CHAIN_ORDER))
                || !same(policy.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME), chain.attributes().get(MapInBootConstants.FactAttribute.PROXY_BEAN_NAME))
                || !same(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_ORDER), securedBy.attributes().get(MapInBootConstants.FactAttribute.POLICY_ORDER))
                || !same(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND), securedBy.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND))
                || !same(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE), securedBy.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE))
                || !same(policy.attributes().get(MapInBootConstants.FactAttribute.POLICY_MATCHER_TYPE),
                        securedBy.attributes().get(MapInBootConstants.FactAttribute.POLICY_MATCHER_TYPE))
                || endpoint.evidenceIds().isEmpty() || chain.evidenceIds().isEmpty()
                || policy.evidenceIds().isEmpty() || securedBy.evidenceIds().isEmpty()
                || !securedBy.evidenceIds().containsAll(endpoint.evidenceIds())
                || !securedBy.evidenceIds().containsAll(policy.evidenceIds())) {
            return null;
        }
        Set<String> evidenceIds = new TreeSet<>();
        evidenceIds.addAll(endpoint.evidenceIds());
        evidenceIds.addAll(chain.evidenceIds());
        evidenceIds.addAll(policy.evidenceIds());
        evidenceIds.addAll(matchedBy.evidenceIds());
        evidenceIds.addAll(securedBy.evidenceIds());
        return new UrlProtection(policy, evidenceIds);
    }

    private List<Relation> methodRelations(AnalysisReport report, Fact endpoint) {
        return report.relations().stream()
                .filter(relation -> relation.type() == EdgeType.SECURED_BY)
                .filter(relation -> "METHOD".equals(relation.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE)))
                .filter(relation -> endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER).equals(relation.sourceKey()))
                .toList();
    }

    private boolean supportedMethod(Fact method) {
        return METHOD_ANNOTATIONS.contains(method.attributes().get(MapInBootConstants.FactAttribute.ANNOTATION_TYPE))
                && !isBlank(method.attributes().get(MapInBootConstants.FactAttribute.METHOD_SECURITY_INFRASTRUCTURE))
                && "true".equalsIgnoreCase(method.attributes().get(SecurityConstants.FactAttribute.PROXY_DETECTED))
                && METHOD_EXPRESSIONS.contains(method.attributes().get(MapInBootConstants.FactAttribute.EXPRESSION_KIND))
                && isSingleAuthority(method.attributes().get(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY));
    }

    private boolean structuredBypass(
            AnalysisReport report,
            Fact endpoint,
            Fact method,
            Relation relation
    ) {
        // Proxy 미적용 Self Invocation을 뒷받침하는 코드 Evidence가 양 Handler를 함께 가리킬 때만 후보
        if (relation.confidence() != Confidence.UNKNOWN
                || !"NOT_APPLICABLE".equals(relation.attributes().get(SecurityConstants.RelationAttribute.PROXY_APPLICABILITY))
                || !"SELF_INVOCATION".equals(relation.attributes().get(SecurityConstants.RelationAttribute.INVOCATION_KIND))
                || !relation.evidenceIds().containsAll(endpoint.evidenceIds())
                || !relation.evidenceIds().containsAll(method.evidenceIds())) {
            return false;
        }
        return report.evidence().stream().anyMatch(evidence ->
                EvidenceSource.CODE_PATTERN == evidence.source()
                        && relation.evidenceIds().contains(evidence.id())
                        && evidence.location().contains(endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                        && evidence.location().contains(method.attributes().get(MapInBootConstants.FactAttribute.HANDLER)));
    }

    private boolean isSingleAuthority(String authority) {
        return authority != null && authority.matches("[A-Za-z0-9_.:-]+")
                && !authority.isBlank();
    }

    private Finding finding(Fact endpoint, UrlProtection url, Fact method, Relation methodRelation) {
        Set<String> evidenceIds = new TreeSet<>(url.evidenceIds());
        evidenceIds.addAll(methodEvidence(method, methodRelation));
        String path = endpoint.attributes().get(MapInBootConstants.FactAttribute.PATH);
        String httpMethod = endpoint.attributes().get(MapInBootConstants.FactAttribute.HTTP_METHOD);
        String policyKind = url.policy().attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND);
        return new Finding(
                idGenerator.generate(RULE_ID, List.of(
                        endpoint.subjectKey(), method.subjectKey(), url.policy().subjectKey(),
                        methodRelation.attributes().get(SecurityConstants.RelationAttribute.INVOCATION_KIND))),
                RULE_ID,
                "Method Security 보호 불일치",
                httpMethod + " " + path + " Endpoint에서 Self Invocation 호출 근거가 확인되었습니다. URL 정책("
                        + policyKind + ")보다 강한 Method Security 선언이 있지만 Proxy 보호 미적용 가능성이 있어 실제 권한 동작 확인이 필요합니다.",
                Confidence.LIKELY,
                List.of(),
                List.of(),
                List.copyOf(evidenceIds),
                "실행 환경에서 Method Security 적용 여부와 실제 호출 Receiver를 확인합니다.");
    }

    private Set<String> methodEvidence(Fact method, Relation relation) {
        Set<String> evidenceIds = new TreeSet<>(method.evidenceIds());
        evidenceIds.addAll(relation.evidenceIds());
        return evidenceIds;
    }

    private Map<String, Fact> factsBySubject(AnalysisReport report, String type) {
        Map<String, Fact> facts = new LinkedHashMap<>();
        FindingData.facts(report, type).stream()
                .sorted(Comparator.comparing(Fact::id))
                .forEach(fact -> facts.putIfAbsent(fact.subjectKey(), fact));
        return facts;
    }

    private Set<String> evidenceIds(List<Evidence> evidence) {
        return evidence.stream().map(Evidence::id).collect(java.util.stream.Collectors.toSet());
    }

    private boolean hasEvidence(Set<String> available, Set<String> required) {
        return !required.isEmpty() && available.containsAll(required);
    }

    private boolean same(String first, String second) {
        return !isBlank(first) && first.equals(second);
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private record UrlProtection(Fact policy, Set<String> evidenceIds) {
    }
}
