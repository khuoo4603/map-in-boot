package com.mapinboot.security.collector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

class BytecodeUsageScannerTest {
    private static final String CLASS_NAME = "com/mapinboot/security/collector/ScannerFixture";

    @Test
    void clearsStringLiteralWhenInstanceOfProducesBoolean() {
        Class<?> fixture = fixture();
        BytecodeUsageScanner.ScanResult result = BytecodeUsageScanner.scan(fixture);
        assertNull(result.diagnostic(), result::diagnostic);

        BytecodeUsageScanner.MethodCall call = result.calls().stream()
                .filter(item -> "java/lang/Boolean".equals(item.owner()) && "valueOf".equals(item.name()))
                .findFirst()
                .orElseThrow();

        assertNull(call.argumentLiteral(0));
    }

    @Test
    void preservesOverloadAndRepeatedCallIdentityDeterministically() {
        Class<?> fixture = fixture();

        BytecodeUsageScanner.ScanResult result = BytecodeUsageScanner.scan(fixture);
        assertNull(result.diagnostic(), result::diagnostic);
        List<BytecodeUsageScanner.MethodCall> calls = result.calls();
        List<BytecodeUsageScanner.MethodCall> targetCalls = calls.stream()
                .filter(item -> CLASS_NAME.equals(item.owner()) && "target".equals(item.name()))
                .toList();

        assertEquals(List.of(
                CLASS_NAME.replace('/', '.') + "#stringCaller(Ljava/lang/String;)V",
                CLASS_NAME.replace('/', '.') + "#stringCaller(Ljava/lang/String;)V",
                CLASS_NAME.replace('/', '.') + "#wideCaller(J)V"),
                targetCalls.stream().map(BytecodeUsageScanner.MethodCall::codeLocation).toList());
        assertEquals(List.of(
                "(Ljava/lang/String;)V", "(Ljava/lang/String;)V", "(J)V"),
                targetCalls.stream().map(BytecodeUsageScanner.MethodCall::descriptor).toList());
        assertEquals(List.of(0, 1, 0), targetCalls.stream().map(BytecodeUsageScanner.MethodCall::occurrence).toList());
        assertEquals(calls, BytecodeUsageScanner.scan(fixture).calls());
    }

    @Test
    void keepsLiteralArgumentsBesideCategoryTwoValuesAndUnknownReturns() {
        Class<?> fixture = fixture();
        BytecodeUsageScanner.ScanResult result = BytecodeUsageScanner.scan(fixture);
        assertNull(result.diagnostic(), result::diagnostic);

        List<BytecodeUsageScanner.MethodCall> consumeCalls = result.calls().stream()
                .filter(item -> CLASS_NAME.equals(item.owner()) && "consume".equals(item.name()))
                .toList();

        assertEquals(2, consumeCalls.size());
        assertEquals("key", consumeCalls.get(0).argumentLiteral(0));
        assertNull(consumeCalls.get(0).argumentLiteral(1));
        assertEquals("returned-key", consumeCalls.get(1).argumentLiteral(0));
        assertNull(consumeCalls.get(1).argumentLiteral(1));
    }

    private Class<?> fixture() {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, CLASS_NAME, null, "java/lang/Object", null);

        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "booleanCaller", "()V", visitor -> {
            visitor.visitLdcInsn("decoy-string");
            visitor.visitTypeInsn(Opcodes.INSTANCEOF, "java/lang/String");
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Boolean", "valueOf",
                    "(Z)Ljava/lang/Boolean;", false);
            visitor.visitInsn(Opcodes.POP);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "stringCaller", "(Ljava/lang/String;)V", visitor -> {
            visitor.visitLdcInsn("first");
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CLASS_NAME, "target", "(Ljava/lang/String;)V", false);
            visitor.visitLdcInsn("second");
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CLASS_NAME, "target", "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "wideCaller", "(J)V", visitor -> {
            visitor.visitVarInsn(Opcodes.LLOAD, 0);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CLASS_NAME, "target", "(J)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "wideArgument", "(J)V", visitor -> {
            visitor.visitLdcInsn("key");
            visitor.visitVarInsn(Opcodes.LLOAD, 0);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CLASS_NAME, "consume",
                    "(Ljava/lang/String;J)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "wideReturn", "()J", visitor -> {
            visitor.visitInsn(Opcodes.LCONST_1);
            visitor.visitInsn(Opcodes.LRETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "returnedWide", "()V", visitor -> {
            visitor.visitLdcInsn("returned-key");
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CLASS_NAME, "wideReturn", "()J", false);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CLASS_NAME, "consume",
                    "(Ljava/lang/String;J)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "target", "(Ljava/lang/String;)V", visitor ->
                visitor.visitInsn(Opcodes.RETURN));
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "target", "(J)V", visitor ->
                visitor.visitInsn(Opcodes.RETURN));
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "consume", "(Ljava/lang/String;J)V", visitor ->
                visitor.visitInsn(Opcodes.RETURN));
        writer.visitEnd();

        byte[] bytes = writer.toByteArray();
        ResourceClassLoader loader = new ResourceClassLoader(CLASS_NAME + ".class", bytes);
        return loader.define(CLASS_NAME.replace('/', '.'), bytes);
    }

    private void method(ClassWriter writer, int access, String name, String descriptor,
                        java.util.function.Consumer<MethodVisitor> body) {
        MethodVisitor visitor = writer.visitMethod(access, name, descriptor, null, null);
        visitor.visitCode();
        body.accept(visitor);
        visitor.visitMaxs(0, 0);
        visitor.visitEnd();
    }

    private static final class ResourceClassLoader extends ClassLoader {
        private final String resourceName;
        private final byte[] bytes;

        private ResourceClassLoader(String resourceName, byte[] bytes) {
            super(BytecodeUsageScannerTest.class.getClassLoader());
            this.resourceName = resourceName;
            this.bytes = bytes;
        }

        private Class<?> define(String name, byte[] classBytes) {
            return defineClass(name, classBytes, 0, classBytes.length);
        }

        @Override
        public InputStream getResourceAsStream(String name) {
            if (resourceName.equals(name)) {
                return new ByteArrayInputStream(bytes);
            }
            return super.getResourceAsStream(name);
        }
    }
}
