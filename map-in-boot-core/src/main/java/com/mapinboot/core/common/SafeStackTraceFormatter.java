package com.mapinboot.core.common;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;

// 예외 메시지와 경로를 제외한 제한형 Stack Trace 진단 생성
public final class SafeStackTraceFormatter {
    private static final int MAX_FRAMES = 20;
    private static final int MAX_LINES = 40;
    private static final int MAX_CAUSES = 8;
    private static final int MAX_IDENTIFIER_LENGTH = 128;

    private SafeStackTraceFormatter() {
    }

    public static String format(String phase, Throwable failure) {
        StringBuilder trace = new StringBuilder();
        int lines = 0;
        if (failure == null) {
            return "[Map in Boot] " + safeIdentifier(phase) + " 안전 진단 상세 | 원인 확인 불가";
        }
        lines = appendLine(trace, lines,
                "[Map in Boot] " + safeIdentifier(phase) + " 안전 진단 상세");
        Set<Throwable> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        Throwable current = failure;
        int frames = 0;
        int causes = 0;
        while (current != null && lines < MAX_LINES && causes < MAX_CAUSES) {
            if (!visited.add(current)) {
                appendLine(trace, lines, "원인 순환 참조 생략");
                break;
            }
            lines = appendLine(trace, lines, "원인 " + safeIdentifier(current.getClass().getSimpleName()));
            StackTraceElement[] stack = current.getStackTrace();
            int framesBeforeCause = frames;
            for (StackTraceElement frame : stack) {
                if (frames >= MAX_FRAMES || lines >= MAX_LINES) {
                    break;
                }
                lines = appendLine(trace, lines, "  at " + safeIdentifier(frame.getClassName())
                        + "." + safeIdentifier(frame.getMethodName()));
                frames++;
            }
            if (stack.length > frames - framesBeforeCause) {
                lines = appendLine(trace, lines, "나머지 Stack Frame 생략");
            }
            causes++;
            try {
                current = current.getCause();
            } catch (RuntimeException exception) {
                appendLine(trace, lines, "원인 연결 조회 실패");
                break;
            }
        }
        if (current != null && causes >= MAX_CAUSES && lines < MAX_LINES) {
            appendLine(trace, lines, "나머지 원인 생략");
        }
        return trace.toString();
    }

    private static int appendLine(StringBuilder trace, int lines, String value) {
        if (lines >= MAX_LINES) {
            return lines;
        }
        if (lines > 0) {
            trace.append('\n');
        }
        trace.append(value);
        return lines + 1;
    }

    private static String safeIdentifier(String value) {
        if (value == null || value.isEmpty()) {
            return "알 수 없음";
        }
        StringBuilder safe = new StringBuilder(Math.min(value.length(), MAX_IDENTIFIER_LENGTH));
        int limit = Math.min(value.length(), MAX_IDENTIFIER_LENGTH);
        for (int index = 0; index < limit; index++) {
            char character = value.charAt(index);
            safe.append(Character.isISOControl(character) || character == '/' || character == '\\' || character == ':'
                    ? '_' : character);
        }
        if (value.length() > MAX_IDENTIFIER_LENGTH) {
            safe.append('…');
        }
        return safe.toString();
    }
}
