package com.mapinboot.security.collector;

import com.mapinboot.core.analysis.bytecode.ClassBytecodeScanner;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.objectweb.asm.Opcodes;
import org.springframework.context.ApplicationContext;

// 기존 Security 수집 계약을 Core의 중립 스캐너에 연결
final class BytecodeUsageScanner {
    private BytecodeUsageScanner() {
    }

    static boolean isAccessDeniedConstructor(String owner, String name) {
        return "<init>".equals(name) && owner.endsWith("AccessDeniedException");
    }

    static boolean isConditional(int opcode) {
        return (opcode >= Opcodes.IFEQ && opcode <= Opcodes.IF_ACMPNE)
                || opcode == Opcodes.IFNULL || opcode == Opcodes.IFNONNULL;
    }

    static boolean isFrameworkOwner(String owner) {
        return owner.startsWith("java/") || owner.startsWith("javax/") || owner.startsWith("jakarta/")
                || owner.startsWith("org/springframework/");
    }

    static ScanResult scan(Class<?> targetClass) {
        return adapt(ClassBytecodeScanner.scan(targetClass));
    }

    static ScanResult scan(Class<?> targetClass, ApplicationContext applicationContext, Object executionScope) {
        ApplicationClassDiscovery.Cached<ClassBytecodeScanner.ScanResult> cached =
                ApplicationClassDiscovery.cachedScan(applicationContext, executionScope,
                        List.of("asm", targetClass), () -> ClassBytecodeScanner.scan(targetClass));
        return adapt(cached.value());
    }

    private static ScanResult adapt(ClassBytecodeScanner.ScanResult result) {
        List<MethodCall> calls = new ArrayList<>();
        for (ClassBytecodeScanner.MethodCall call : result.calls()) {
            calls.add(new MethodCall(call.codeLocation(), call.owner(), call.name(), call.descriptor(),
                    call.argumentLiterals(), call.occurrence()));
        }
        return new ScanResult(calls, result.diagnostic());
    }

    record ScanResult(List<MethodCall> calls, String diagnostic) {
        ScanResult {
            calls = List.copyOf(calls);
        }
    }

    record MethodCall(String codeLocation, String owner, String name, String descriptor,
                      List<String> argumentLiterals, int occurrence) {
        MethodCall {
            argumentLiterals = Collections.unmodifiableList(new ArrayList<>(argumentLiterals));
        }

        String argumentLiteral(int index) {
            return index < argumentLiterals.size() ? argumentLiterals.get(index) : null;
        }
    }
}
