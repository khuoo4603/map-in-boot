package com.mapinboot.core.collection.model;

import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import java.util.List;

public record CollectionResult(
        String adapterId,
        List<Fact> facts,
        List<Evidence> evidence,
        AnalysisStatus status,
        List<AdapterDiagnostic> diagnostics
) {
    /**
     * 수집 불가 상태를 빈 READY 결과와 구분하는 공통 UNKNOWN 결과
     *
     * @param adapterId 수집기 식별자
     * @param summary 확인하지 못한 수집 대상 요약
     * @return 빈 Fact·Evidence와 INVALID_STATE 진단을 포함한 UNKNOWN 결과
     */
    public static CollectionResult unavailable(String adapterId, String summary) {
        return new CollectionResult(adapterId, List.of(), List.of(), AnalysisStatus.UNKNOWN,
                List.of(new AdapterDiagnostic(adapterId, ErrorCode.INVALID_STATE, summary)));
    }

    public CollectionResult {
        facts = List.copyOf(facts);
        evidence = List.copyOf(evidence);
        diagnostics = List.copyOf(diagnostics);
    }
}
