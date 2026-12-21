package com.mapinboot.security.analyzer;

import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

// Analyzer 입력 Fact 및 Evidence 조회 처리
final class AnalysisData {

    private AnalysisData() {
    }

    // 보고서 입력 순서를 유지한 Fact 유형 조회
    static List<Fact> facts(CollectionReport report, String type) {
        return report.facts().stream()
                .filter(fact -> fact != null && type.equals(fact.type()))
                .toList();
    }

    // Subject 기준 순서를 적용한 Fact 유형 조회
    static List<Fact> factsBySubject(CollectionReport report, String type) {
        return facts(report, type).stream()
                .sorted(Comparator.comparing(Fact::subjectKey))
                .toList();
    }

    // 최초 Evidence를 유지하는 ID 인덱스 생성
    static Map<String, Evidence> evidenceById(List<Evidence> evidence) {
        Map<String, Evidence> result = new LinkedHashMap<>();
        for (Evidence item : evidence) {
            if (item != null && item.id() != null) {
                result.putIfAbsent(item.id(), item);
            }
        }
        return result;
    }
}
