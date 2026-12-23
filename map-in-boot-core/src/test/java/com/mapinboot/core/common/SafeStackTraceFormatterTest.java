package com.mapinboot.core.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class SafeStackTraceFormatterTest {

    @Test
    void boundsFramesAndLinesAndOmitsMessagesAndSourcePaths() {
        RuntimeException root = new RuntimeException("secret-root-message");
        RuntimeException cause = new RuntimeException("secret-cause-message");
        StackTraceElement[] frames = new StackTraceElement[25];
        for (int index = 0; index < frames.length; index++) {
            frames[index] = new StackTraceElement("sample.Class\nname", "method\u0001name",
                    "C:\\secret\\source.java", index);
        }
        root.setStackTrace(frames);
        cause.setStackTrace(frames);
        root.initCause(cause);

        String trace = SafeStackTraceFormatter.format("수집 단계", root);

        assertEquals(20, trace.lines().filter(line -> line.startsWith("  at ")).count());
        assertTrue(trace.lines().count() <= 40);
        assertFalse(trace.contains("secret-root-message"));
        assertFalse(trace.contains("secret-cause-message"));
        assertFalse(trace.contains("secret\\source.java"));
        assertFalse(trace.contains('\n' + "name"));
        assertTrue(trace.contains("Class_name.method_name"));
    }

    @Test
    void terminatesOnCauseCycles() {
        CyclicFailure failure = new CyclicFailure();
        failure.setStackTrace(new StackTraceElement[0]);
        failure.cause = failure;

        String trace = SafeStackTraceFormatter.format("종료 단계", failure);

        assertTrue(trace.contains("원인 순환 참조 생략"));
        assertTrue(trace.lines().count() <= 40);
    }

    @Test
    void sanitizesPathSeparatorsInCraftedFrameIdentifiers() {
        RuntimeException failure = new RuntimeException();
        failure.setStackTrace(new StackTraceElement[] {
            new StackTraceElement("C:\\secret\\Danger", "method/path", "source.java", 7)
        });

        String trace = SafeStackTraceFormatter.format("실행 단계", failure);

        assertFalse(trace.contains("C:\\secret"));
        assertFalse(trace.contains("method/path"));
    }

    private static final class CyclicFailure extends RuntimeException {
        private Throwable cause;

        @Override
        public synchronized Throwable getCause() {
            return cause;
        }
    }
}
