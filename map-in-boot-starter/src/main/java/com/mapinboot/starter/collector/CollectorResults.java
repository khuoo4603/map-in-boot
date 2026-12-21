package com.mapinboot.starter.collector;

import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.AnalysisStatus;
import java.util.List;

// Starter 수집 대상 부재를 빈 READY 결과와 구분하는 UNKNOWN·Diagnostic 생성
final class CollectorResults {
    private CollectorResults() {
    }

    static CollectionResult unavailable(String id, String summary) {
        return new CollectionResult(id, List.of(), List.of(), AnalysisStatus.UNKNOWN,
                List.of(new AdapterDiagnostic(id, ErrorCode.INVALID_STATE, summary)));
    }
}
