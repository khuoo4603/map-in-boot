package com.mapinboot.security.finding;

import com.mapinboot.security.common.SecurityConstants;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.evidence.Fact;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

// Finding Rule의 공통 준비 상태, Fact 및 Evidence 조회
final class FindingData {

    private FindingData() {
    }

    static boolean chainAnalysisReady(AnalysisReport report) {
        // Endpoint·Chain 수집과 최초 일치 분석이 모두 READY일 때만 Chain Finding 판정 허용
        return report != null && report.collectionReport() != null
                && report.collectionReport().statusByAdapter().get(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING) == AnalysisStatus.READY
                && report.collectionReport().statusByAdapter().get(SecurityConstants.AdapterId.SECURITY_CHAIN) == AnalysisStatus.READY
                && report.statusByAdapter().get(SecurityConstants.AdapterId.SECURITY_ENDPOINT_CHAIN_MATCHING) == AnalysisStatus.READY;
    }

    static List<Fact> facts(AnalysisReport report, String type) {
        return report.collectionReport().facts().stream()
                .filter(fact -> fact != null && type.equals(fact.type()))
                .sorted(Comparator.comparing(Fact::subjectKey).thenComparing(Fact::id))
                .toList();
    }

    static Map<String, Fact> factsBySubject(AnalysisReport report, String type) {
        Map<String, Fact> facts = new TreeMap<>();
        report.collectionReport().facts().stream()
                .filter(fact -> fact != null && type.equals(fact.type()))
                .sorted(Comparator.comparing(Fact::id))
                .forEach(fact -> facts.putIfAbsent(fact.subjectKey(), fact));
        return facts;
    }

    static boolean hasEvidence(Fact fact, Set<String> availableEvidence) {
        return fact != null && !fact.evidenceIds().isEmpty()
                && fact.evidenceIds().stream().allMatch(id -> id != null && !id.isBlank())
                && availableEvidence.containsAll(fact.evidenceIds());
    }
}
