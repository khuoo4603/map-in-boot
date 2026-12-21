package com.mapinboot.core.analysis;

import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisResult;
import java.util.Set;

// 분석 Adapter 확장 계약
public interface AnalysisAdapter {
    /** 분석 순서와 진단에 사용하는 안정된 Adapter 식별자
     * @return Adapter 식별자
     */
    String id();

    /** Adapter 역할을 나타내는 설명
     * @return 역할 설명
     */
    String getDescription();

    /** 분석 대상으로 선언한 Fact 유형
     * @return 지원 Fact 유형 집합
     */
    Set<String> getSupportedTypes();

    /** Adapter 분석 실행 여부
     * @return 활성화 상태
     */
    default boolean enabled() {
        return true;
    }

    /** 분석 결과 확정 전에 수집 완료를 요구하는 Fact 유형
     * @return 필수 Fact 유형 집합
     */
    default Set<String> requiredFactTypes() {
        return Set.of();
    }

    /** CollectionReport를 기반으로 분석 관계를 추가 생성
     * @param context 수집 결과와 서비스 식별자를 보유한 분석 문맥
     * @return Adapter 상태와 Relation 및 Evidence를 포함한 분석 결과
     */
    AnalysisResult analyze(AnalysisContext context);
}
