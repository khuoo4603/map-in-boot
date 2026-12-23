package com.mapinboot.core.graph;

import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

// Stable ID와 Graph Fingerprint의 공통 해시 처리
final class GraphHash {

    private GraphHash() {
    }

    // 길이 구분 직렬화 입력의 SHA-256 계산
    static String sha256(List<String> parts) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(serialize(parts).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException exception) {
            throw new MapInBootException(ErrorCode.HASH_FAILED, "SHA-256 계산 실패", exception);
        }
    }

    private static String serialize(List<String> parts) {
        StringBuilder value = new StringBuilder();
        for (String part : parts) {
            value.append(part.length()).append(':').append(part);
        }
        return value.toString();
    }
}
