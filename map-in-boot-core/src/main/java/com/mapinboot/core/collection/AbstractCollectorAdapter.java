package com.mapinboot.core.collection;

import java.util.Objects;
import java.util.Set;

/** 수집 Adapter의 불변 메타데이터 공통 기반 */
public abstract class AbstractCollectorAdapter implements CollectorAdapter {
    private final String adapterId;
    private final String description;
    private final Set<String> supportedTypes;

    /** 생성 시 메타데이터 검증 및 지원 유형 집합 복사
     * @param adapterId 안정된 Adapter 식별자
     * @param description 역할 설명
     * @param supportedTypes 지원 Fact 유형
     */
    protected AbstractCollectorAdapter(String adapterId, String description, Set<String> supportedTypes) {
        if (adapterId == null || adapterId.isBlank()) {
            throw new IllegalArgumentException("Adapter ID must not be blank");
        }
        this.adapterId = adapterId;
        this.description = Objects.requireNonNull(description);
        this.supportedTypes = Set.copyOf(Objects.requireNonNull(supportedTypes));
    }

    @Override
    public final String id() {
        return adapterId;
    }

    @Override
    public final String getDescription() {
        return description;
    }

    @Override
    public final Set<String> getSupportedTypes() {
        return supportedTypes;
    }

    @Override
    public final String toString() {
        return getClass().getSimpleName()
                + "[id=" + adapterId
                + ", supportedTypes=" + supportedTypes
                + ", description=" + description + "]";
    }
}
