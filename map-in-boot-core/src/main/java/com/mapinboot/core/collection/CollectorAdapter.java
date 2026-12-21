package com.mapinboot.core.collection;

import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionResult;
import java.util.Set;

// 수집 Adapter 확장 계약
public interface CollectorAdapter {
    /** 수집 상태와 의존성을 연결하는 안정된 Adapter 식별자
     * @return Adapter 식별자
     */
    String id();

    /** Collector 역할을 나타내는 설명
     * @return 역할 설명
     */
    String getDescription();

    /** Collector가 생성하는 Fact 유형
     * @return 지원 Fact 유형 집합
     */
    Set<String> getSupportedTypes();

    /** Collector 실행 여부
     * @return 활성화 상태
     */
    default boolean enabled() {
        return true;
    }

    /** READY 상태를 요구하는 선행 Collector 식별자
     * @return 선행 Collector 식별자 집합
     */
    default Set<String> dependsOn() {
        return Set.of();
    }

    /** 실행에서 관찰한 Fact와 Evidence 수집
     * @param context ApplicationContext와 서비스 식별자를 보유한 수집 문맥
     * @return 수집 상태, 관찰 결과 및 진단을 포함한 결과
     */
    CollectionResult collect(CollectionContext context);
}
