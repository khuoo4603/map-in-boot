package com.mapinboot.security.finding;

import com.mapinboot.security.common.SecurityConstants;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.finding.Finding;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

// 독립 상태 요구와 완결된 상태 우회 경로의 평가
public final class StateBypassFindingRule {
    private static final String RULE_ID = "STATE_BYPASS";


    private final FindingIdGenerator idGenerator = new FindingIdGenerator();

    public List<Finding> evaluate(AnalysisReport report) {
        if (report == null || report.collectionReport() == null) {
            return List.of();
        }
        Set<String> availableEvidence = evidenceById(report).keySet();
        Map<String, Fact> requirements = factsBySubject(report, MapInBootConstants.FactType.BUSINESS_SECURITY_STATE, true);
        Map<String, Fact> evaluations = factsBySubject(report, MapInBootConstants.FactType.BUSINESS_STATE_EVALUATION, false);
        Map<String, Finding> findings = new LinkedHashMap<>();

        for (Fact requirement : requirements.values()) {
            if (!FindingData.hasEvidence(requirement, availableEvidence)) {
                continue;
            }
            for (Fact evaluation : evaluations.values()) {
                // 동일 요구의 완전 지원 BYPASS_PATH와 양쪽 Evidence를 모두 확인
                if (!matches(requirement, evaluation)
                        || !"BYPASS_PATH".equals(evaluation.attributes().get(MapInBootConstants.FactAttribute.PATH_OUTCOME))
                        || !"COMPLETE_SUPPORTED_PATH".equals(evaluation.attributes().get(MapInBootConstants.FactAttribute.COVERAGE))
                        || !FindingData.hasEvidence(evaluation, availableEvidence)) {
                    continue;
                }
                Set<String> evidenceIds = new TreeSet<>(requirement.evidenceIds());
                evidenceIds.addAll(evaluation.evidenceIds());
                Finding finding = new Finding(
                        idGenerator.generate(RULE_ID, List.of(
                                requirement.subjectKey(), evaluation.subjectKey())),
                        RULE_ID,
                        "업무 보안 상태 검증 우회 경로",
                        "선언된 업무 보안 상태 요구가 확인된 경로에서 상태 검증 없이 보호 업무에 도달할 수 있습니다.",
                        Confidence.CONFIRMED,
                        List.of(),
                        List.of(),
                        evidenceIds.stream().toList(),
                        "보호 업무 호출 이전에 요구 Claim 조회·비교와 실패 시 거부가 모든 지원 경로에 적용되는지 확인하세요.");
                addFinding(findings, finding);
            }
        }
        return findings.values().stream()
                .sorted(Comparator.comparing(Finding::id))
                .toList();
    }

    private Map<String, Fact> factsBySubject(AnalysisReport report, String type, boolean requires) {
        Map<String, Fact> factsBySubject = new LinkedHashMap<>();
        for (Fact fact : FindingData.facts(report, type)) {
            if (requires != MapInBootConstants.StateAction.REQUIRES.equals(fact.attributes().get(MapInBootConstants.FactAttribute.STATE_ACTION))) {
                continue;
            }
            Fact existing = factsBySubject.putIfAbsent(fact.subjectKey(), fact);
            if (existing != null && !existing.equals(fact)) {
                throw new MapInBootException(ErrorCode.INVALID_STATE,
                        "업무 보안 상태 Fact 식별 충돌");
            }
        }
        return factsBySubject;
    }

    private boolean matches(Fact requirement, Fact evaluation) {
        return same(requirement.subjectKey(), evaluation.attributes().get(MapInBootConstants.FactAttribute.REQUIREMENT_KEY))
                && same(requirement.attributes().get(MapInBootConstants.FactAttribute.HANDLER), evaluation.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                && same(requirement.attributes().get(MapInBootConstants.FactAttribute.STATE_NAME), evaluation.attributes().get(MapInBootConstants.FactAttribute.STATE_NAME))
                && requirement.attributes().getOrDefault(SecurityConstants.FactAttribute.CLAIM, "")
                .equals(evaluation.attributes().getOrDefault(MapInBootConstants.FactAttribute.CLAIM_NAME, ""));
    }

    private Map<String, Evidence> evidenceById(AnalysisReport report) {
        Map<String, Evidence> evidenceById = new LinkedHashMap<>();
        for (Evidence evidence : report.evidence()) {
            if (evidence == null || isBlank(evidence.id())) {
                throw new MapInBootException(ErrorCode.INVALID_STATE,
                        "업무 보안 상태 Evidence 식별자 누락");
            }
            Evidence existing = evidenceById.putIfAbsent(evidence.id(), evidence);
            if (existing != null && !existing.equals(evidence)) {
                throw new MapInBootException(ErrorCode.INVALID_STATE,
                        "업무 보안 상태 Evidence 식별 충돌");
            }
        }
        return evidenceById;
    }

    private void addFinding(Map<String, Finding> findings, Finding finding) {
        Finding existing = findings.putIfAbsent(finding.id(), finding);
        if (existing != null && !existing.equals(finding)) {
            throw new MapInBootException(ErrorCode.INVALID_STATE,
                    "업무 보안 상태 Finding 식별 충돌");
        }
    }

    private boolean same(String first, String second) {
        return !isBlank(first) && first.equals(second);
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
