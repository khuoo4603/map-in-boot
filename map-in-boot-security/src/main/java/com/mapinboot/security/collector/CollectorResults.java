package com.mapinboot.security.collector;

import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.AnalysisStatus;
import java.util.List;

// 필수 입력이나 Runtime 대상을 확보하지 못한 수집 결과의 UNKNOWN·Diagnostic 표준화
final class CollectorResults {
    private CollectorResults() {
    }

    static CollectionResult unavailable(String id, String summary) {
        return new CollectionResult(id, List.of(), List.of(), AnalysisStatus.UNKNOWN,
                List.of(new AdapterDiagnostic(id, ErrorCode.INVALID_STATE, summary)));
    }
}
