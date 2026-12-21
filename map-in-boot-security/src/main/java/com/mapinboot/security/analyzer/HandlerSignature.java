package com.mapinboot.security.analyzer;

import java.util.List;

// Endpoint Handler 식별 문자열의 구성
record HandlerSignature(String className, String methodName, List<String> parameterTypes) {

    // 클래스·메서드·매개변수 형식 파싱
    static HandlerSignature parse(String value) {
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
