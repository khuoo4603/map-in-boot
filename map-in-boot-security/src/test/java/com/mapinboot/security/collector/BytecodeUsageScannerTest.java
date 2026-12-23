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
    private static final String STACK_CLASS_NAME = "com/mapinboot/security/collector/StackEffectFixture";
    private static final String CONTROL_FLOW_CLASS_NAME = "com/mapinboot/security/collector/ControlFlowFixture";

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
                CLASS_NAME.replace('/', '.') + "#stringCaller(Ljava/lang/String;)V",
                CLASS_NAME.replace('/', '.') + "#stringCaller(Ljava/lang/String;)V",
                CLASS_NAME.replace('/', '.') + "#wideCaller(J)V"),
                targetCalls.stream().map(BytecodeUsageScanner.MethodCall::codeLocation).toList());
        assertEquals(List.of(
                "(Ljava/lang/String;)V", "(Ljava/lang/String;)V", "(Ljava/lang/String;)V", "(Ljava/lang/String;)V", "(J)V"),
                targetCalls.stream().map(BytecodeUsageScanner.MethodCall::descriptor).toList());
        assertEquals(List.of(0, 1, 2, 3, 0), targetCalls.stream().map(BytecodeUsageScanner.MethodCall::occurrence).toList());
        assertEquals(calls, BytecodeUsageScanner.scan(fixture).calls());
    }

    @Test
    void preservesLiteralArgumentAcrossNoOpAndCheckcast() {
        BytecodeUsageScanner.ScanResult result = BytecodeUsageScanner.scan(fixture());
        List<BytecodeUsageScanner.MethodCall> calls = result.calls().stream()
                .filter(item -> CLASS_NAME.equals(item.owner()) && "target".equals(item.name()))
                .filter(item -> item.codeLocation().endsWith("stringCaller(Ljava/lang/String;)V"))
                .toList();

        assertEquals("after-noop", calls.get(2).argumentLiteral(0));
        assertEquals("after-checkcast", calls.get(3).argumentLiteral(0));
    }

    @Test
    void preservesLowerLiteralAcrossArithmeticArrayFieldAndInvokeEffects() throws Exception {
        Class<?> fixture = stackFixture();
        for (String caller : List.of("integerArithmetic", "floatArithmetic", "longArithmetic", "doubleArithmetic",
                "conversion", "comparison", "longShift", "arrayAccess", "fieldRead", "fieldWrite",
                "staticRead", "staticWrite", "arrayAllocation", "multiArrayAllocation", "invokeReturn")) {
            fixture.getDeclaredMethod(caller).invoke(null);
        }

        assertStackCall(fixture, "integerArithmetic", "(Ljava/lang/String;I)V", "integer-key", 1);
        assertStackCall(fixture, "floatArithmetic", "(Ljava/lang/String;F)V", "float-key", 1);
        assertStackCall(fixture, "longArithmetic", "(Ljava/lang/String;J)V", "long-key", 1);
        assertStackCall(fixture, "doubleArithmetic", "(Ljava/lang/String;D)V", "double-key", 1);
        assertStackCall(fixture, "conversion", "(Ljava/lang/String;J)V", "converted-key", 1);
        assertStackCall(fixture, "comparison", "(Ljava/lang/String;I)V", "compared-key", 1);
        assertStackCall(fixture, "longShift", "(Ljava/lang/String;J)V", "shifted-key", 1);
        assertStackCall(fixture, "arrayAccess", "(Ljava/lang/String;I)V", "array-key", 1);
        assertStackCall(fixture, "fieldRead", "(Ljava/lang/String;I)V", "field-read-key", 1);
        assertStackCall(fixture, "fieldWrite", "(Ljava/lang/String;)V", "field-write-key", 1);
        assertStackCall(fixture, "staticRead", "(Ljava/lang/String;I)V", "static-read-key", 1);
        assertStackCall(fixture, "staticWrite", "(Ljava/lang/String;)V", "static-write-key", 1);
        assertStackCall(fixture, "arrayAllocation", "(Ljava/lang/String;)V", "array-allocation-key", 1);
        assertStackCall(fixture, "multiArrayAllocation", "(Ljava/lang/String;)V", "multi-array-key", 1);
        assertStackCall(fixture, "invokeReturn", "(Ljava/lang/String;I)V", "invoke-key", 1);
    }

    @Test
    void implementsAllCategoryAwareStackManipulationForms() throws Exception {
        Class<?> fixture = stackFixture();
        for (String caller : List.of("dupCaller", "dupX1Caller", "dupX2WideCaller", "dupX2SinglesCaller",
                "dup2WideCaller", "dup2SinglesCaller", "dup2X1WideCaller", "dup2X1SinglesCaller",
                "dup2X2SinglesCaller", "dup2X2WideSinglesCaller", "dup2X2WideOnTopCaller",
                "dup2X2WideWideCaller", "pop2SinglesCaller", "pop2WideCaller", "swapCaller")) {
            fixture.getDeclaredMethod(caller).invoke(null);
        }

        assertEquals("dup-key", stackCall(fixture, "dupCaller").argumentLiteral(0));
        assertEquals("dup-key", stackCall(fixture, "dupCaller").argumentLiteral(1));
        assertEquals("dup-x1-key", stackCall(fixture, "dupX1Caller").argumentLiteral(0));
        assertEquals("dup-x1-key", stackCall(fixture, "dupX1Caller").argumentLiteral(2));
        assertEquals("dup-x2-wide-key", stackCall(fixture, "dupX2WideCaller").argumentLiteral(0));
        assertEquals("dup-x2-wide-key", stackCall(fixture, "dupX2WideCaller").argumentLiteral(2));
        assertEquals("dup-x2-singles-key", stackCall(fixture, "dupX2SinglesCaller").argumentLiteral(1));
        assertEquals("dup-x2-top", stackCall(fixture, "dupX2SinglesCaller").argumentLiteral(0));
        assertEquals("dup-x2-top", stackCall(fixture, "dupX2SinglesCaller").argumentLiteral(3));
        assertEquals("dup2-wide-key", stackCall(fixture, "dup2WideCaller").argumentLiteral(0));
        assertEquals("dup2-singles-key", stackCall(fixture, "dup2SinglesCaller").argumentLiteral(0));
        assertEquals("dup2X1-wide-key", stackCall(fixture, "dup2X1WideCaller").argumentLiteral(1));
        assertEquals("dup2X1-singles-key", stackCall(fixture, "dup2X1SinglesCaller").argumentLiteral(2));
        assertEquals("dup2X2-singles-key", stackCall(fixture, "dup2X2SinglesCaller").argumentLiteral(2));
        assertEquals("dup2X2-wide-singles-key", stackCall(fixture, "dup2X2WideSinglesCaller").argumentLiteral(1));
        assertEquals("dup2X2-wide-singles-key", stackCall(fixture, "dup2X2WideSinglesCaller").argumentLiteral(4));
        assertEquals("dup2X2-wide-on-top-key", stackCall(fixture, "dup2X2WideOnTopCaller").argumentLiteral(1));
        assertEquals("(DJD)V", stackCall(fixture, "dup2X2WideWideCaller").descriptor());
        assertNull(stackCall(fixture, "dup2X2WideWideCaller").argumentLiteral(0));
        assertEquals("pop2-singles-key", stackCall(fixture, "pop2SinglesCaller").argumentLiteral(0));
        assertEquals("pop2-wide-key", stackCall(fixture, "pop2WideCaller").argumentLiteral(0));
        assertEquals("swap-key", stackCall(fixture, "swapCaller").argumentLiteral(1));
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

    @Test
    void invalidatesLinearValuesAtBranchSwitchLoopAndHandlerTargets() throws Exception {
        Class<?> fixture = controlFlowFixture();
        assertInvocation(fixture, "branchJoin", new Class<?>[] {boolean.class}, new Object[] {true}, "branch-left");
        assertInvocation(fixture, "branchJoin", new Class<?>[] {boolean.class}, new Object[] {false}, "branch-right");
        assertInvocation(fixture, "sameBranchJoin", new Class<?>[] {boolean.class}, new Object[] {true}, "same-key");
        assertInvocation(fixture, "sameBranchJoin", new Class<?>[] {boolean.class}, new Object[] {false}, "same-key");
        assertInvocation(fixture, "lookupSwitch", new Class<?>[] {int.class}, new Object[] {1}, "lookup-one");
        assertInvocation(fixture, "lookupSwitch", new Class<?>[] {int.class}, new Object[] {2}, "lookup-default");
        assertInvocation(fixture, "tableSwitch", new Class<?>[] {int.class}, new Object[] {0}, "table-zero");
        assertInvocation(fixture, "tableSwitch", new Class<?>[] {int.class}, new Object[] {1}, "table-one");
        assertInvocation(fixture, "tableSwitch", new Class<?>[] {int.class}, new Object[] {2}, "table-default");
        assertInvocation(fixture, "unreachableGoto", new Class<?>[] {String.class}, new Object[] {"live-key"}, "live-key");
        assertInvocation(fixture, "loopExit", new Class<?>[] {String.class, boolean.class},
                new Object[] {"live-key", false}, "live-key");
        assertInvocation(fixture, "loopExit", new Class<?>[] {String.class, boolean.class},
                new Object[] {"live-key", true}, "loop-key");
        assertInvocation(fixture, "handlerJoin", new Class<?>[0], new Object[0], "handler-key");
        assertInvocation(fixture, "localReassignment", new Class<?>[0], new Object[0], "replacement-key");
        assertInvocation(fixture, "wideLocalOverlap", new Class<?>[0], new Object[0], "replacement-wide-key");
        assertInvocation(fixture, "iincPreservesOtherLocal", new Class<?>[0], new Object[0], "surviving-key");
        assertInvocation(fixture, "dynamicResult", new Class<?>[0], new Object[0], "prefix-dynamic-input");
        fixture.getDeclaredMethod("interfaceInvocation", Runnable.class).invoke(null, (Runnable) () -> { });
        fixture.getDeclaredMethod("virtualInvocation", String.class).invoke(null, "value");

        BytecodeUsageScanner.ScanResult result = BytecodeUsageScanner.scan(fixture);
        assertNull(result.diagnostic(), result::diagnostic);
        for (String caller : List.of(
                "branchJoin(Z)V", "sameBranchJoin(Z)V", "lookupSwitch(I)V", "tableSwitch(I)V",
                "unreachableGoto(Ljava/lang/String;)V", "loopExit(Ljava/lang/String;Z)V", "handlerJoin()V")) {
            BytecodeUsageScanner.MethodCall call = result.calls().stream()
                    .filter(item -> CONTROL_FLOW_CLASS_NAME.equals(item.owner()) && "target".equals(item.name()))
                    .filter(item -> item.codeLocation().endsWith("#" + caller))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("Missing target call from " + caller));
            assertNull(call.argumentLiteral(0), caller);
        }
        assertNull(result.calls().stream()
                .filter(item -> item.codeLocation().endsWith("#dynamicResult()V") && "target".equals(item.name()))
                .findFirst().orElseThrow().argumentLiteral(0));
        assertEquals(1L, result.calls().stream()
                .filter(item -> item.codeLocation().endsWith("#interfaceInvocation(Ljava/lang/Runnable;)V"))
                .filter(item -> "java/lang/Runnable".equals(item.owner()) && "run".equals(item.name()))
                .count());
        assertEquals(1L, result.calls().stream()
                .filter(item -> item.codeLocation().endsWith("#virtualInvocation(Ljava/lang/String;)V"))
                .filter(item -> "java/lang/String".equals(item.owner()) && "length".equals(item.name()))
                .count());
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
            visitor.visitLdcInsn("after-noop");
            visitor.visitInsn(Opcodes.NOP);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CLASS_NAME, "target", "(Ljava/lang/String;)V", false);
            visitor.visitLdcInsn("after-checkcast");
            visitor.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/String");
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

    private Class<?> controlFlowFixture() {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, CONTROL_FLOW_CLASS_NAME, null, "java/lang/Object", null);
        writer.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "observed", "Ljava/lang/String;", null, null)
                .visitEnd();

        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "branchJoin", "(Z)V", visitor -> {
            org.objectweb.asm.Label alternate = new org.objectweb.asm.Label();
            org.objectweb.asm.Label join = new org.objectweb.asm.Label();
            visitor.visitVarInsn(Opcodes.ILOAD, 0);
            visitor.visitJumpInsn(Opcodes.IFEQ, alternate);
            visitor.visitLdcInsn("branch-left");
            visitor.visitJumpInsn(Opcodes.GOTO, join);
            visitor.visitLabel(alternate);
            visitor.visitLdcInsn("branch-right");
            visitor.visitLabel(join);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "sameBranchJoin", "(Z)V", visitor -> {
            org.objectweb.asm.Label alternate = new org.objectweb.asm.Label();
            org.objectweb.asm.Label join = new org.objectweb.asm.Label();
            visitor.visitVarInsn(Opcodes.ILOAD, 0);
            visitor.visitJumpInsn(Opcodes.IFEQ, alternate);
            visitor.visitLdcInsn("same-key");
            visitor.visitJumpInsn(Opcodes.GOTO, join);
            visitor.visitLabel(alternate);
            visitor.visitLdcInsn("same-key");
            visitor.visitLabel(join);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "lookupSwitch", "(I)V", visitor -> {
            org.objectweb.asm.Label defaultCase = new org.objectweb.asm.Label();
            org.objectweb.asm.Label matchingCase = new org.objectweb.asm.Label();
            org.objectweb.asm.Label join = new org.objectweb.asm.Label();
            visitor.visitVarInsn(Opcodes.ILOAD, 0);
            visitor.visitLookupSwitchInsn(defaultCase, new int[] {1}, new org.objectweb.asm.Label[] {matchingCase});
            visitor.visitLabel(matchingCase);
            visitor.visitLdcInsn("lookup-one");
            visitor.visitJumpInsn(Opcodes.GOTO, join);
            visitor.visitLabel(defaultCase);
            visitor.visitLdcInsn("lookup-default");
            visitor.visitLabel(join);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "tableSwitch", "(I)V", visitor -> {
            org.objectweb.asm.Label defaultCase = new org.objectweb.asm.Label();
            org.objectweb.asm.Label firstCase = new org.objectweb.asm.Label();
            org.objectweb.asm.Label secondCase = new org.objectweb.asm.Label();
            org.objectweb.asm.Label join = new org.objectweb.asm.Label();
            visitor.visitVarInsn(Opcodes.ILOAD, 0);
            visitor.visitTableSwitchInsn(0, 1, defaultCase, firstCase, secondCase);
            visitor.visitLabel(firstCase);
            visitor.visitLdcInsn("table-zero");
            visitor.visitJumpInsn(Opcodes.GOTO, join);
            visitor.visitLabel(secondCase);
            visitor.visitLdcInsn("table-one");
            visitor.visitJumpInsn(Opcodes.GOTO, join);
            visitor.visitLabel(defaultCase);
            visitor.visitLdcInsn("table-default");
            visitor.visitLabel(join);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "unreachableGoto", "(Ljava/lang/String;)V", visitor -> {
            org.objectweb.asm.Label join = new org.objectweb.asm.Label();
            visitor.visitVarInsn(Opcodes.ALOAD, 0);
            visitor.visitVarInsn(Opcodes.ASTORE, 1);
            visitor.visitJumpInsn(Opcodes.GOTO, join);
            visitor.visitLdcInsn("unreachable-key");
            visitor.visitVarInsn(Opcodes.ASTORE, 1);
            visitor.visitLabel(join);
            visitor.visitVarInsn(Opcodes.ALOAD, 1);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "loopExit", "(Ljava/lang/String;Z)V", visitor -> {
            org.objectweb.asm.Label loop = new org.objectweb.asm.Label();
            org.objectweb.asm.Label exit = new org.objectweb.asm.Label();
            visitor.visitVarInsn(Opcodes.ALOAD, 0);
            visitor.visitVarInsn(Opcodes.ASTORE, 2);
            visitor.visitLabel(loop);
            visitor.visitVarInsn(Opcodes.ILOAD, 1);
            visitor.visitJumpInsn(Opcodes.IFEQ, exit);
            visitor.visitLdcInsn("loop-key");
            visitor.visitVarInsn(Opcodes.ASTORE, 2);
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitVarInsn(Opcodes.ISTORE, 1);
            visitor.visitJumpInsn(Opcodes.GOTO, loop);
            visitor.visitLabel(exit);
            visitor.visitVarInsn(Opcodes.ALOAD, 2);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "localReassignment", "()V", visitor -> {
            visitor.visitLdcInsn("original-key");
            visitor.visitVarInsn(Opcodes.ASTORE, 0);
            visitor.visitLdcInsn("replacement-key");
            visitor.visitVarInsn(Opcodes.ASTORE, 0);
            visitor.visitVarInsn(Opcodes.ALOAD, 0);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "wideLocalOverlap", "()V", visitor -> {
            visitor.visitLdcInsn("original-wide-key");
            visitor.visitVarInsn(Opcodes.ASTORE, 2);
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitVarInsn(Opcodes.LSTORE, 1);
            visitor.visitLdcInsn("replacement-wide-key");
            visitor.visitVarInsn(Opcodes.ASTORE, 2);
            visitor.visitVarInsn(Opcodes.ALOAD, 2);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "iincPreservesOtherLocal", "()V", visitor -> {
            visitor.visitLdcInsn("surviving-key");
            visitor.visitVarInsn(Opcodes.ASTORE, 0);
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitVarInsn(Opcodes.ISTORE, 1);
            visitor.visitIincInsn(1, 1);
            visitor.visitVarInsn(Opcodes.ALOAD, 0);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dynamicResult", "()V", visitor -> {
            org.objectweb.asm.Handle bootstrap = new org.objectweb.asm.Handle(Opcodes.H_INVOKESTATIC,
                    "java/lang/invoke/StringConcatFactory", "makeConcatWithConstants",
                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                            + "Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;", false);
            visitor.visitLdcInsn("dynamic-input");
            visitor.visitInvokeDynamicInsn("makeConcatWithConstants", "(Ljava/lang/String;)Ljava/lang/String;",
                    bootstrap, "prefix-\u0001");
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "interfaceInvocation", "(Ljava/lang/Runnable;)V",
                visitor -> {
                    visitor.visitVarInsn(Opcodes.ALOAD, 0);
                    visitor.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/lang/Runnable", "run", "()V", true);
                    visitor.visitInsn(Opcodes.RETURN);
                });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "virtualInvocation", "(Ljava/lang/String;)V",
                visitor -> {
                    visitor.visitVarInsn(Opcodes.ALOAD, 0);
                    visitor.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "length", "()I", false);
                    visitor.visitInsn(Opcodes.POP);
                    visitor.visitInsn(Opcodes.RETURN);
                });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "handlerJoin", "()V", visitor -> {
            org.objectweb.asm.Label start = new org.objectweb.asm.Label();
            org.objectweb.asm.Label end = new org.objectweb.asm.Label();
            org.objectweb.asm.Label handler = new org.objectweb.asm.Label();
            org.objectweb.asm.Label join = new org.objectweb.asm.Label();
            visitor.visitTryCatchBlock(start, end, handler, "java/lang/RuntimeException");
            visitor.visitLabel(start);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "maybeThrow", "()V", false);
            visitor.visitLdcInsn("normal-key");
            visitor.visitVarInsn(Opcodes.ASTORE, 0);
            visitor.visitLabel(end);
            visitor.visitJumpInsn(Opcodes.GOTO, join);
            visitor.visitLabel(handler);
            visitor.visitInsn(Opcodes.POP);
            visitor.visitLdcInsn("handler-key");
            visitor.visitVarInsn(Opcodes.ASTORE, 0);
            visitor.visitLabel(join);
            visitor.visitVarInsn(Opcodes.ALOAD, 0);
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, CONTROL_FLOW_CLASS_NAME, "target",
                    "(Ljava/lang/String;)V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "target", "(Ljava/lang/String;)V", visitor -> {
            visitor.visitVarInsn(Opcodes.ALOAD, 0);
            visitor.visitFieldInsn(Opcodes.PUTSTATIC, CONTROL_FLOW_CLASS_NAME, "observed", "Ljava/lang/String;");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "maybeThrow", "()V", visitor -> {
            visitor.visitTypeInsn(Opcodes.NEW, "java/lang/RuntimeException");
            visitor.visitInsn(Opcodes.DUP);
            visitor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/RuntimeException", "<init>", "()V", false);
            visitor.visitInsn(Opcodes.ATHROW);
        });
        writer.visitEnd();

        byte[] bytes = writer.toByteArray();
        ResourceClassLoader loader = new ResourceClassLoader(CONTROL_FLOW_CLASS_NAME + ".class", bytes);
        return loader.define(CONTROL_FLOW_CLASS_NAME.replace('/', '.'), bytes);
    }

    private void assertInvocation(
            Class<?> fixture, String methodName, Class<?>[] parameterTypes, Object[] arguments, String expected)
            throws Exception {
        fixture.getDeclaredMethod(methodName, parameterTypes).invoke(null, arguments);
        java.lang.reflect.Field observed = fixture.getDeclaredField("observed");
        observed.setAccessible(true);
        assertEquals(expected, observed.get(null), methodName);
    }

    private Class<?> stackFixture() {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, STACK_CLASS_NAME, null, "java/lang/Object", null);
        writer.visitField(Opcodes.ACC_PUBLIC, "instanceValue", "I", null, null).visitEnd();
        writer.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "staticValue", "I", null, null).visitEnd();

        method(writer, Opcodes.ACC_PUBLIC, "<init>", "()V", visitor -> {
            visitor.visitVarInsn(Opcodes.ALOAD, 0);
            visitor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "integerArithmetic", "()V", visitor -> {
            visitor.visitLdcInsn("integer-key");
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitInsn(Opcodes.ICONST_2);
            visitor.visitInsn(Opcodes.IADD);
            stackTarget(visitor, "(Ljava/lang/String;I)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "floatArithmetic", "()V", visitor -> {
            visitor.visitLdcInsn("float-key");
            visitor.visitInsn(Opcodes.FCONST_0);
            visitor.visitInsn(Opcodes.FCONST_1);
            visitor.visitInsn(Opcodes.FMUL);
            stackTarget(visitor, "(Ljava/lang/String;F)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "longArithmetic", "()V", visitor -> {
            visitor.visitLdcInsn("long-key");
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitInsn(Opcodes.LCONST_1);
            visitor.visitInsn(Opcodes.LADD);
            stackTarget(visitor, "(Ljava/lang/String;J)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "doubleArithmetic", "()V", visitor -> {
            visitor.visitLdcInsn("double-key");
            visitor.visitInsn(Opcodes.DCONST_0);
            visitor.visitInsn(Opcodes.DCONST_1);
            visitor.visitInsn(Opcodes.DMUL);
            stackTarget(visitor, "(Ljava/lang/String;D)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "conversion", "()V", visitor -> {
            visitor.visitLdcInsn("converted-key");
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitInsn(Opcodes.I2L);
            stackTarget(visitor, "(Ljava/lang/String;J)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "comparison", "()V", visitor -> {
            visitor.visitLdcInsn("compared-key");
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitInsn(Opcodes.LCONST_1);
            visitor.visitInsn(Opcodes.LCMP);
            stackTarget(visitor, "(Ljava/lang/String;I)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "longShift", "()V", visitor -> {
            visitor.visitLdcInsn("shifted-key");
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitInsn(Opcodes.LSHL);
            stackTarget(visitor, "(Ljava/lang/String;J)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "arrayAccess", "()V", visitor -> {
            visitor.visitLdcInsn("array-key");
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_INT);
            visitor.visitInsn(Opcodes.DUP);
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitInsn(Opcodes.ICONST_3);
            visitor.visitInsn(Opcodes.IASTORE);
            visitor.visitInsn(Opcodes.DUP);
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitInsn(Opcodes.IALOAD);
            visitor.visitInsn(Opcodes.SWAP);
            visitor.visitInsn(Opcodes.POP);
            stackTarget(visitor, "(Ljava/lang/String;I)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "fieldRead", "()V", visitor -> {
            visitor.visitLdcInsn("field-read-key");
            visitor.visitTypeInsn(Opcodes.NEW, STACK_CLASS_NAME);
            visitor.visitInsn(Opcodes.DUP);
            visitor.visitMethodInsn(Opcodes.INVOKESPECIAL, STACK_CLASS_NAME, "<init>", "()V", false);
            visitor.visitFieldInsn(Opcodes.GETFIELD, STACK_CLASS_NAME, "instanceValue", "I");
            stackTarget(visitor, "(Ljava/lang/String;I)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "fieldWrite", "()V", visitor -> {
            visitor.visitLdcInsn("field-write-key");
            visitor.visitTypeInsn(Opcodes.NEW, STACK_CLASS_NAME);
            visitor.visitInsn(Opcodes.DUP);
            visitor.visitMethodInsn(Opcodes.INVOKESPECIAL, STACK_CLASS_NAME, "<init>", "()V", false);
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitFieldInsn(Opcodes.PUTFIELD, STACK_CLASS_NAME, "instanceValue", "I");
            stackTarget(visitor, "(Ljava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "staticRead", "()V", visitor -> {
            visitor.visitLdcInsn("static-read-key");
            visitor.visitFieldInsn(Opcodes.GETSTATIC, STACK_CLASS_NAME, "staticValue", "I");
            stackTarget(visitor, "(Ljava/lang/String;I)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "staticWrite", "()V", visitor -> {
            visitor.visitLdcInsn("static-write-key");
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitFieldInsn(Opcodes.PUTSTATIC, STACK_CLASS_NAME, "staticValue", "I");
            stackTarget(visitor, "(Ljava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "arrayAllocation", "()V", visitor -> {
            visitor.visitLdcInsn("array-allocation-key");
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/String");
            visitor.visitInsn(Opcodes.POP);
            stackTarget(visitor, "(Ljava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "multiArrayAllocation", "()V", visitor -> {
            visitor.visitLdcInsn("multi-array-key");
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitMultiANewArrayInsn("[[I", 2);
            visitor.visitInsn(Opcodes.POP);
            stackTarget(visitor, "(Ljava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "invokeReturn", "()V", visitor -> {
            visitor.visitLdcInsn("invoke-key");
            visitor.visitMethodInsn(Opcodes.INVOKESTATIC, STACK_CLASS_NAME, "unknownInt", "()I", false);
            stackTarget(visitor, "(Ljava/lang/String;I)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "unknownInt", "()I", visitor -> {
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitInsn(Opcodes.IRETURN);
        });

        addStackManipulationMethods(writer);
        for (String descriptor : List.of(
                "(Ljava/lang/String;I)V", "(Ljava/lang/String;F)V", "(Ljava/lang/String;J)V",
                "(Ljava/lang/String;D)V", "(Ljava/lang/String;)V", "(Ljava/lang/String;Ljava/lang/String;)V",
                "(Ljava/lang/String;ILjava/lang/String;)V", "(Ljava/lang/String;JLjava/lang/String;)V",
                "(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;)V", "(Ljava/lang/String;ILjava/lang/String;I)V",
                "(Ljava/lang/String;JJ)V",
                "(JLjava/lang/String;IJ)V",
                "(JLjava/lang/String;J)V", "(IILjava/lang/String;II)V", "(IILjava/lang/String;III)V",
                "(ILjava/lang/String;JILjava/lang/String;)V", "(ILjava/lang/String;JI)V", "(DJD)V",
                "(ILjava/lang/String;)V")) {
            method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "opcodeTarget", descriptor,
                    visitor -> visitor.visitInsn(Opcodes.RETURN));
        }
        writer.visitEnd();

        byte[] bytes = writer.toByteArray();
        ResourceClassLoader loader = new ResourceClassLoader(STACK_CLASS_NAME + ".class", bytes);
        return loader.define(STACK_CLASS_NAME.replace('/', '.'), bytes);
    }

    private void addStackManipulationMethods(ClassWriter writer) {
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dupCaller", "()V", visitor -> {
            visitor.visitLdcInsn("dup-key");
            visitor.visitInsn(Opcodes.DUP);
            stackTarget(visitor, "(Ljava/lang/String;Ljava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dupX1Caller", "()V", visitor -> {
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitLdcInsn("dup-x1-key");
            visitor.visitInsn(Opcodes.DUP_X1);
            stackTarget(visitor, "(Ljava/lang/String;ILjava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dupX2WideCaller", "()V", visitor -> {
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitLdcInsn("dup-x2-wide-key");
            visitor.visitInsn(Opcodes.DUP_X2);
            stackTarget(visitor, "(Ljava/lang/String;JLjava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dupX2SinglesCaller", "()V", visitor -> {
            visitor.visitLdcInsn("dup-x2-singles-key");
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitLdcInsn("dup-x2-top");
            visitor.visitInsn(Opcodes.DUP_X2);
            stackTarget(visitor, "(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dup2WideCaller", "()V", visitor -> {
            visitor.visitLdcInsn("dup2-wide-key");
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitInsn(Opcodes.DUP2);
            stackTarget(visitor, "(Ljava/lang/String;JJ)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dup2SinglesCaller", "()V", visitor -> {
            visitor.visitLdcInsn("dup2-singles-key");
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitInsn(Opcodes.DUP2);
            stackTarget(visitor, "(Ljava/lang/String;ILjava/lang/String;I)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dup2X1WideCaller", "()V", visitor -> {
            visitor.visitLdcInsn("dup2X1-wide-key");
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitInsn(Opcodes.DUP2_X1);
            stackTarget(visitor, "(JLjava/lang/String;J)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dup2X1SinglesCaller", "()V", visitor -> {
            visitor.visitLdcInsn("dup2X1-singles-key");
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitInsn(Opcodes.DUP2_X1);
            stackTarget(visitor, "(IILjava/lang/String;II)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dup2X2SinglesCaller", "()V", visitor -> {
            visitor.visitLdcInsn("dup2X2-singles-key");
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitInsn(Opcodes.ICONST_2);
            visitor.visitInsn(Opcodes.DUP2_X2);
            stackTarget(visitor, "(IILjava/lang/String;III)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dup2X2WideSinglesCaller", "()V", visitor -> {
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitLdcInsn("dup2X2-wide-singles-key");
            visitor.visitInsn(Opcodes.DUP2_X2);
            stackTarget(visitor, "(ILjava/lang/String;JILjava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dup2X2WideOnTopCaller", "()V", visitor -> {
            visitor.visitLdcInsn("dup2X2-wide-on-top-key");
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitInsn(Opcodes.DUP2_X2);
            stackTarget(visitor, "(JLjava/lang/String;IJ)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "dup2X2WideWideCaller", "()V", visitor -> {
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitInsn(Opcodes.DCONST_0);
            visitor.visitInsn(Opcodes.DUP2_X2);
            stackTarget(visitor, "(DJD)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "pop2SinglesCaller", "()V", visitor -> {
            visitor.visitLdcInsn("pop2-singles-key");
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitInsn(Opcodes.ICONST_1);
            visitor.visitInsn(Opcodes.POP2);
            stackTarget(visitor, "(Ljava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "pop2WideCaller", "()V", visitor -> {
            visitor.visitLdcInsn("pop2-wide-key");
            visitor.visitInsn(Opcodes.LCONST_0);
            visitor.visitInsn(Opcodes.POP2);
            stackTarget(visitor, "(Ljava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
        method(writer, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "swapCaller", "()V", visitor -> {
            visitor.visitLdcInsn("swap-key");
            visitor.visitInsn(Opcodes.ICONST_0);
            visitor.visitInsn(Opcodes.SWAP);
            stackTarget(visitor, "(ILjava/lang/String;)V");
            visitor.visitInsn(Opcodes.RETURN);
        });
    }

    private void stackTarget(MethodVisitor visitor, String descriptor) {
        visitor.visitMethodInsn(Opcodes.INVOKESTATIC, STACK_CLASS_NAME, "opcodeTarget", descriptor, false);
    }

    private void assertStackCall(Class<?> fixture, String caller, String descriptor, String key, int unknownIndex) {
        BytecodeUsageScanner.MethodCall call = stackCall(fixture, caller);
        assertEquals(descriptor, call.descriptor());
        assertEquals(key, call.argumentLiteral(0));
        assertNull(call.argumentLiteral(unknownIndex));
    }

    private BytecodeUsageScanner.MethodCall stackCall(Class<?> fixture, String caller) {
        List<BytecodeUsageScanner.MethodCall> calls = BytecodeUsageScanner.scan(fixture).calls().stream()
                .filter(call -> STACK_CLASS_NAME.equals(call.owner()) && "opcodeTarget".equals(call.name()))
                .filter(call -> call.codeLocation().endsWith("#" + caller + "()V"))
                .toList();
        assertEquals(1, calls.size(), () -> caller + " calls=" + calls);
        return calls.get(0);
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
