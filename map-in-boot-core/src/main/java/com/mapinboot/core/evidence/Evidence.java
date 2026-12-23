package com.mapinboot.core.evidence;

import com.mapinboot.core.common.status.EvidenceSource;

// Fact·Relation을 뒷받침하는 근거의 출처와 위치 정보
public record Evidence(
        String id,
        EvidenceSource source,
        String location,
        String summary
) {
}
