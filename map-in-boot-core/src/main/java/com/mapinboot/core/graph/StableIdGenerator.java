package com.mapinboot.core.graph;

import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.common.type.NodeType;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

// 구조 입력만으로 재현 가능한 Node·Edge ID 생성
public class StableIdGenerator {

    // 서비스·NodeType·구조 키 기반 Node Stable ID 생성
    public String generate(String serviceId, NodeType nodeType, String structuralKey) {
        if (isBlank(serviceId) || nodeType == null || isBlank(structuralKey)) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Node 식별 입력 누락");
        }
        return GraphHash.sha256(List.of("node", serviceId, nodeType.name(), structuralKey));
    }

    /**
     * 구분자가 포함된 구성 요소를 모호성 없이 구조 키로 변환
     * @param namespace 엔티티 종류 식별값
     * @param components 구조 키 구성 요소
     * @return 길이 구분 SHA-256 구조 키
     * @throws MapInBootException 필수 입력 누락 또는 빈 구성 요소
     */
    public String structuralKey(String namespace, String... components) {
        if (isBlank(namespace) || components == null || components.length == 0) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "구조 키 입력 누락");
        }
        List<String> parts = new ArrayList<>(components.length + 2);
        parts.add("structural-key");
        parts.add(namespace);
        for (String component : components) {
            if (isBlank(component)) {
                throw new MapInBootException(ErrorCode.INVALID_CONFIG, "구조 키 구성 요소 오류");
            }
            parts.add(component);
        }
        return GraphHash.sha256(parts);
    }

    // 출발·도착 Node와 관계 정체성 기반 Edge Stable ID 생성
    public String generateEdge(
            String sourceNodeId,
            String targetNodeId,
            EdgeType edgeType,
            Map<String, String> identityAttributes
    ) {
        if (isBlank(sourceNodeId) || isBlank(targetNodeId) || edgeType == null || identityAttributes == null) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Edge 식별 입력 누락");
        }
        List<String> parts = new ArrayList<>(List.of("edge", sourceNodeId, targetNodeId, edgeType.name()));
        // Map 삽입 순서 제거를 위한 Key 정렬
        identityAttributes.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .forEach(entry -> {
                    if (isBlank(entry.getKey()) || entry.getValue() == null) {
                        throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Edge 식별 속성 오류");
                    }
                    parts.add(entry.getKey());
                    parts.add(entry.getValue());
                });
        return GraphHash.sha256(parts);
    }

    // 단순 문자열 결합 충돌 방지용 길이 구분 직렬화
    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
