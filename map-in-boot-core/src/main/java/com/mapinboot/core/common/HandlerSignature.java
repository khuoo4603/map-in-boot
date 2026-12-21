package com.mapinboot.core.common;

import java.util.List;

// Endpoint Handler 식별 문자열의 생성 및 파싱 계약
public record HandlerSignature(String className, String methodName, List<String> parameterTypes) {
    public HandlerSignature {
        parameterTypes = List.copyOf(parameterTypes);
    }

    /**
     * Handler 식별 문자열 생성
     *
     * @param className Handler 클래스명
     * @param methodName 메서드명
     * @param parameterTypes 매개변수 타입명
     * @return 기존 Handler 식별 형식
     */
    public static String format(String className, String methodName, List<String> parameterTypes) {
        return className + "#" + methodName + "(" + String.join(",", parameterTypes) + ")";
    }

    /**
     * 기존 Handler 식별 문자열 파싱
     *
     * @param value Handler 식별 문자열
     * @return 파싱 결과 또는 입력 형식이 유효하지 않을 때 null
     */
    public static HandlerSignature parse(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        int separator = value.indexOf('#');
        int open = value.indexOf('(', separator + 1);
        int close = value.lastIndexOf(')');
        if (separator <= 0 || open <= separator || close < open) {
            return null;
        }
        String parameters = value.substring(open + 1, close);
        List<String> parameterTypes = parameters.isBlank() ? List.of() : List.of(parameters.split(",", -1));
        return new HandlerSignature(value.substring(0, separator), value.substring(separator + 1, open), parameterTypes);
    }
}
