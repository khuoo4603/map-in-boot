package com.mapinboot.core.analysis.bytecode;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.IdentityHashMap;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

// Class Resource 기반 JVM Method Invocation·정적 문자열 추적
public final class ClassBytecodeScanner {
    private static final ThreadLocal<IdentityHashMap<Class<?>, ClassScan>> EXECUTION_SCANS = new ThreadLocal<>();

    private ClassBytecodeScanner() {
    }

    /**
     * 같은 수집 실행에서만 Class 바이트코드 결과를 공유하고 실행 종료 시 정리
     * @param action 실행 작업
     * @param <T> 실행 결과 형식
     * @return 실행 결과
     */
    public static <T> T withExecutionScope(Supplier<T> action) {
        Objects.requireNonNull(action, "action");
        IdentityHashMap<Class<?>, ClassScan> previous = EXECUTION_SCANS.get();
        EXECUTION_SCANS.set(new IdentityHashMap<>());
        try {
            return action.get();
        } finally {
            IdentityHashMap<Class<?>, ClassScan> current = EXECUTION_SCANS.get();
            if (current != null) current.clear();
            if (previous == null) EXECUTION_SCANS.remove();
            else EXECUTION_SCANS.set(previous);
        }
    }

    /**
     * 지정 Class 리소스에서 메서드 호출과 직접 확인되는 문자열 값을 수집
     * @param targetClass 수집할 Class
     * @return 호출, 리터럴 반환 및 접근 실패 진단
     * @throws NullPointerException targetClass 누락
     */
    public static ScanResult scan(Class<?> targetClass) {
        ClassScan scan = scanClassResource(targetClass);
        if (scan.visitor() == null) {
            return new ScanResult(List.of(), List.of(), scan.diagnostic());
        }
        return new ScanResult(scan.visitor().calls(), scan.visitor().literalReturns(), null);
    }

    /**
     * 메서드 호출의 직접 상수와 직선형 반환값 출처 수집
     * @param targetClass 수집할 Class
     * @return 호출 근거 및 접근 실패 진단
     * @throws NullPointerException targetClass 누락
     */
    public static DetailedScanResult scanDetailed(Class<?> targetClass) {
        ClassScan scan = scanClassResource(targetClass);
        if (scan.visitor() == null) {
            return new DetailedScanResult(List.of(), scan.diagnostic());
        }
        return new DetailedScanResult(scan.visitor().callSites(), null);
    }

    /**
     * 메서드 호출·리터럴 반환 및 상세 호출 근거를 한 번의 Class 방문으로 수집
     * @param targetClass 수집할 Class
     * @return 기본·상세 호출 결과와 접근 실패 진단
     * @throws NullPointerException targetClass 누락
     */
    public static CombinedScanResult scanCombined(Class<?> targetClass) {
        ClassScan scan = scanClassResource(targetClass);
        if (scan.visitor() == null) {
            return new CombinedScanResult(
                    new ScanResult(List.of(), List.of(), scan.diagnostic()),
                    new DetailedScanResult(List.of(), scan.diagnostic()));
        }
        return new CombinedScanResult(
                new ScanResult(scan.visitor().calls(), scan.visitor().literalReturns(), null),
                new DetailedScanResult(scan.visitor().callSites(), null));
    }

    private static ClassScan scanClassResource(Class<?> targetClass) {
        IdentityHashMap<Class<?>, ClassScan> scans = EXECUTION_SCANS.get();
        if (scans == null) return readClassResource(targetClass);
        ClassScan existing = scans.get(targetClass);
        if (existing != null) return existing;
        ClassScan scan = readClassResource(targetClass);
        scans.put(targetClass, scan);
        return scan;
    }

    private static ClassScan readClassResource(Class<?> targetClass) {
        String resourceName = targetClass.getName().replace('.', '/') + ".class";
        ClassLoader classLoader = targetClass.getClassLoader();
        InputStream input = classLoader == null
                ? ClassLoader.getSystemResourceAsStream(resourceName)
                : classLoader.getResourceAsStream(resourceName);
        // Class Resource 접근 실패를 빈 결과와 진단으로 반환해 호출부의 불확실성 처리 유지
        if (input == null) {
            return new ClassScan(null, "Class 바이트코드 조회 불가: " + targetClass.getName());
        }
        try (input) {
            UsageClassVisitor visitor = new UsageClassVisitor(targetClass.getName());
            new ClassReader(input).accept(visitor, ClassReader.SKIP_FRAMES);
            return new ClassScan(visitor, null);
        } catch (IOException exception) {
            return new ClassScan(null, "Class 바이트코드 읽기 실패: " + targetClass.getName());
        } catch (IllegalArgumentException exception) {
            return new ClassScan(null, "지원하지 않는 Class 바이트코드 형식: " + targetClass.getName());
        }
    }

    private record ClassScan(UsageClassVisitor visitor, String diagnostic) {
    }

    public record ScanResult(List<MethodCall> calls, List<LiteralReturn> literalReturns, String diagnostic) {
        public ScanResult {
            calls = List.copyOf(calls);
            literalReturns = List.copyOf(literalReturns);
        }
    }

    public record LiteralReturn(String codeLocation, String value, int occurrence) {
    }

    public record MethodCall(
            String codeLocation,
            String owner,
            String name,
            String descriptor,
            List<String> argumentLiterals,
            int occurrence
    ) {
        public MethodCall {
            argumentLiterals = Collections.unmodifiableList(new ArrayList<>(argumentLiterals));
        }

        public String argumentLiteral(int index) {
            return index < argumentLiterals.size() ? argumentLiterals.get(index) : null;
        }
    }

    public record DetailedScanResult(List<CallSite> calls, String diagnostic) {
        public DetailedScanResult {
            calls = List.copyOf(calls);
        }
    }

    public record CombinedScanResult(ScanResult simple, DetailedScanResult detailed) {
    }

    public record CallSite(
            String codeLocation,
            String owner,
            String name,
            String descriptor,
            List<String> argumentLiterals,
            List<String> primitiveArgumentConstants,
            String receiverType,
            InvocationOrigin receiverOrigin,
            int occurrence
    ) {
        public CallSite {
            argumentLiterals = Collections.unmodifiableList(new ArrayList<>(argumentLiterals));
            primitiveArgumentConstants = Collections.unmodifiableList(new ArrayList<>(primitiveArgumentConstants));
        }

        public String argumentLiteral(int index) {
            return index >= 0 && index < argumentLiterals.size() ? argumentLiterals.get(index) : null;
        }

        public String primitiveArgumentConstant(int index) {
            return index >= 0 && index < primitiveArgumentConstants.size()
                    ? primitiveArgumentConstants.get(index) : null;
        }
    }

    public record InvocationOrigin(
            String owner,
            String name,
            String descriptor,
            List<String> argumentLiterals,
            List<String> primitiveArgumentConstants,
            int occurrence
    ) {
        public InvocationOrigin {
            argumentLiterals = Collections.unmodifiableList(new ArrayList<>(argumentLiterals));
            primitiveArgumentConstants = Collections.unmodifiableList(new ArrayList<>(primitiveArgumentConstants));
        }
    }

    private record StackValue(
            String literal,
            String primitiveConstant,
            int slots,
            String declaredType,
            InvocationOrigin origin
    ) {
        private static StackValue unknown(int slots) {
            return new StackValue(null, null, slots, null, null);
        }
    }

    private static final class UsageClassVisitor extends ClassVisitor {
        private final String className;
        private final List<MethodCall> calls = new ArrayList<>();
        private final List<CallSite> callSites = new ArrayList<>();
        private final List<LiteralReturn> literalReturns = new ArrayList<>();

        private UsageClassVisitor(String className) {
            super(Opcodes.ASM9);
            this.className = className;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                         String signature, String[] exceptions) {
            return new UsageMethodVisitor(className, name, descriptor, calls, callSites, literalReturns);
        }

        private List<MethodCall> calls() {
            return List.copyOf(calls);
        }

        private List<CallSite> callSites() {
            return List.copyOf(callSites);
        }

        private List<LiteralReturn> literalReturns() {
            return List.copyOf(literalReturns);
        }
    }

    private static final class UsageMethodVisitor extends MethodVisitor {
        private final String codeLocation;
        private final Deque<StackValue> stack = new LinkedList<>();
        private final Map<Integer, StackValue> locals = new HashMap<>();
        private final Set<org.objectweb.asm.Label> branchTargets = new HashSet<>();
        private final Set<org.objectweb.asm.Label> exceptionHandlers = new HashSet<>();
        private final List<MethodCall> calls;
        private final List<CallSite> callSites;
        private final List<LiteralReturn> literalReturns;
        private int occurrence;
        private int returnOccurrence;

        private UsageMethodVisitor(
                String className, String methodName, String methodDescriptor, List<MethodCall> calls,
                List<CallSite> callSites, List<LiteralReturn> literalReturns) {
            super(Opcodes.ASM9);
            this.codeLocation = className + "#" + methodName + methodDescriptor;
            this.calls = calls;
            this.callSites = callSites;
            this.literalReturns = literalReturns;
        }

        @Override
        public void visitLdcInsn(Object value) {
            int slots = value instanceof Long || value instanceof Double ? 2
                    : value instanceof org.objectweb.asm.ConstantDynamic dynamic
                            ? Type.getType(dynamic.getDescriptor()).getSize() : 1;
            String literal = value instanceof String string ? string : null;
            String primitive = value instanceof Integer || value instanceof Long || value instanceof Float
                    || value instanceof Double ? value.toString() : null;
            String descriptor = value instanceof String ? Type.getDescriptor(String.class)
                    : value instanceof Integer ? "I" : value instanceof Long ? "J"
                    : value instanceof Float ? "F" : value instanceof Double ? "D" : null;
            pushValue(new StackValue(literal, primitive, slots, descriptor, null), slots);
        }

        @Override
        public void visitVarInsn(int opcode, int varIndex) {
            if (opcode == Opcodes.ASTORE) {
                storeLocal(varIndex, popValue(1));
                return;
            }
            if (opcode == Opcodes.ALOAD) {
                pushValue(locals.getOrDefault(varIndex, StackValue.unknown(1)), 1);
                return;
            }
            if (opcode >= Opcodes.ISTORE && opcode <= Opcodes.DSTORE) {
                int slots = opcode == Opcodes.LSTORE || opcode == Opcodes.DSTORE ? 2 : 1;
                pop(slots);
                storeLocal(varIndex, StackValue.unknown(slots));
                return;
            }
            if (opcode >= Opcodes.ILOAD && opcode <= Opcodes.DLOAD) {
                int slots = opcode == Opcodes.LLOAD || opcode == Opcodes.DLOAD ? 2 : 1;
                pushValue(StackValue.unknown(slots), slots);
                return;
            }
            stack.clear();
            locals.clear();
        }

        @Override
        public void visitIincInsn(int varIndex, int increment) {
            clearLocal(varIndex);
        }

        @Override
        public void visitTypeInsn(int opcode, String type) {
            if (opcode == Opcodes.NEW) {
                stack.push(StackValue.unknown(1));
            } else if (opcode == Opcodes.ANEWARRAY) {
                pop(1);
                stack.push(StackValue.unknown(1));
            } else if (opcode == Opcodes.CHECKCAST) {
                // CHECKCAST는 Operand Stack 값의 출처 보존
            } else if (opcode == Opcodes.INSTANCEOF) {
                pop(1);
                stack.push(StackValue.unknown(1));
            } else {
                stack.clear();
            }
        }

        @Override
        public void visitInsn(int opcode) {
            switch (opcode) {
                case Opcodes.NOP -> {
                }
                case Opcodes.ACONST_NULL -> stack.push(StackValue.unknown(1));
                case Opcodes.ICONST_M1 -> pushPrimitiveConstant(-1, 1, "I");
                case Opcodes.ICONST_0 -> pushPrimitiveConstant(0, 1, "I");
                case Opcodes.ICONST_1 -> pushPrimitiveConstant(1, 1, "I");
                case Opcodes.ICONST_2 -> pushPrimitiveConstant(2, 1, "I");
                case Opcodes.ICONST_3 -> pushPrimitiveConstant(3, 1, "I");
                case Opcodes.ICONST_4 -> pushPrimitiveConstant(4, 1, "I");
                case Opcodes.ICONST_5 -> pushPrimitiveConstant(5, 1, "I");
                case Opcodes.FCONST_0 -> pushPrimitiveConstant(0, 1, "F");
                case Opcodes.FCONST_1 -> pushPrimitiveConstant(1, 1, "F");
                case Opcodes.FCONST_2 -> pushPrimitiveConstant(2, 1, "F");
                case Opcodes.LCONST_0 -> pushPrimitiveConstant(0, 2, "J");
                case Opcodes.LCONST_1 -> pushPrimitiveConstant(1, 2, "J");
                case Opcodes.DCONST_0 -> pushPrimitiveConstant(0, 2, "D");
                case Opcodes.DCONST_1 -> pushPrimitiveConstant(1, 2, "D");
                case Opcodes.IALOAD, Opcodes.FALOAD, Opcodes.AALOAD, Opcodes.BALOAD,
                        Opcodes.CALOAD, Opcodes.SALOAD -> arrayLoad(1);
                case Opcodes.LALOAD, Opcodes.DALOAD -> arrayLoad(2);
                case Opcodes.IASTORE, Opcodes.FASTORE, Opcodes.AASTORE, Opcodes.BASTORE,
                        Opcodes.CASTORE, Opcodes.SASTORE -> arrayStore(1);
                case Opcodes.LASTORE, Opcodes.DASTORE -> arrayStore(2);
                case Opcodes.POP -> pop(1);
                case Opcodes.POP2 -> popCategoryTwo();
                case Opcodes.DUP -> duplicate();
                case Opcodes.DUP_X1 -> duplicateUnderOne();
                case Opcodes.DUP_X2 -> duplicateUnderTwo();
                case Opcodes.DUP2 -> duplicateTwo();
                case Opcodes.DUP2_X1 -> duplicateTwoUnderOne();
                case Opcodes.DUP2_X2 -> duplicateTwoUnderTwo();
                case Opcodes.SWAP -> swap();
                case Opcodes.IADD, Opcodes.ISUB, Opcodes.IMUL, Opcodes.IDIV, Opcodes.IREM,
                        Opcodes.IAND, Opcodes.IOR, Opcodes.IXOR -> binary(1, 1);
                case Opcodes.LADD, Opcodes.LSUB, Opcodes.LMUL, Opcodes.LDIV, Opcodes.LREM,
                        Opcodes.LAND, Opcodes.LOR, Opcodes.LXOR -> binary(2, 2);
                case Opcodes.FADD, Opcodes.FSUB, Opcodes.FMUL, Opcodes.FDIV, Opcodes.FREM -> binary(1, 1);
                case Opcodes.DADD, Opcodes.DSUB, Opcodes.DMUL, Opcodes.DDIV, Opcodes.DREM -> binary(2, 2);
                case Opcodes.ISHL, Opcodes.ISHR, Opcodes.IUSHR -> shift(1);
                case Opcodes.LSHL, Opcodes.LSHR, Opcodes.LUSHR -> shift(2);
                case Opcodes.INEG, Opcodes.FNEG -> unary(1, 1);
                case Opcodes.LNEG, Opcodes.DNEG -> unary(2, 2);
                case Opcodes.I2L, Opcodes.I2D, Opcodes.F2L, Opcodes.F2D -> unary(1, 2);
                case Opcodes.L2I, Opcodes.L2F, Opcodes.D2I, Opcodes.D2F -> unary(2, 1);
                case Opcodes.I2F, Opcodes.F2I, Opcodes.I2B, Opcodes.I2C, Opcodes.I2S -> unary(1, 1);
                case Opcodes.L2D, Opcodes.D2L -> unary(2, 2);
                case Opcodes.LCMP, Opcodes.DCMPL, Opcodes.DCMPG -> compare(2);
                case Opcodes.FCMPL, Opcodes.FCMPG -> compare(1);
                case Opcodes.ARRAYLENGTH -> {
                    pop(1);
                    stack.push(StackValue.unknown(1));
                }
                case Opcodes.MONITORENTER, Opcodes.MONITOREXIT -> pop(1);
                case Opcodes.ARETURN -> {
                    StackValue value = popValue(1);
                    if (value.literal() != null) {
                        literalReturns.add(new LiteralReturn(codeLocation, value.literal(), returnOccurrence++));
                    }
                    stack.clear();
                }
                case Opcodes.IRETURN, Opcodes.FRETURN -> {
                    pop(1);
                    stack.clear();
                }
                case Opcodes.LRETURN, Opcodes.DRETURN -> {
                    pop(2);
                    stack.clear();
                }
                case Opcodes.ATHROW, Opcodes.RETURN -> stack.clear();
                // 지원되지 않는 명령 뒤의 Operand Stack 근거 무효화
                default -> stack.clear();
            }
        }

        @Override
        public void visitIntInsn(int opcode, int operand) {
            if (opcode == Opcodes.NEWARRAY) {
                pop(1);
                stack.push(StackValue.unknown(1));
            } else if (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH) {
                pushPrimitiveConstant(operand, 1, "I");
            } else {
                stack.clear();
            }
        }

        @Override
        public void visitLabel(org.objectweb.asm.Label label) {
            if (branchTargets.remove(label)) {
                stack.clear();
                locals.clear();
            }
            if (exceptionHandlers.contains(label)) {
                stack.clear();
                locals.clear();
                stack.push(StackValue.unknown(1));
            }
        }

        @Override
        public void visitJumpInsn(int opcode, org.objectweb.asm.Label label) {
            branchTargets.add(label);
            // 분기 경로를 합성하지 않고 스택·지역 변수 추적을 초기화
            stack.clear();
            locals.clear();
        }

        @Override
        public void visitLookupSwitchInsn(
                org.objectweb.asm.Label defaultHandler, int[] keys, org.objectweb.asm.Label[] labels) {
            branchTargets.add(defaultHandler);
            for (org.objectweb.asm.Label label : labels) {
                branchTargets.add(label);
            }
            stack.clear();
            locals.clear();
        }

        @Override
        public void visitTableSwitchInsn(
                int min, int max, org.objectweb.asm.Label defaultHandler, org.objectweb.asm.Label... labels) {
            branchTargets.add(defaultHandler);
            for (org.objectweb.asm.Label label : labels) {
                branchTargets.add(label);
            }
            stack.clear();
            locals.clear();
        }

        @Override
        public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
            if (opcode == Opcodes.GETSTATIC || opcode == Opcodes.GETFIELD) {
                if (opcode == Opcodes.GETFIELD) {
                    pop(1);
                }
                int slots = Type.getType(descriptor).getSize();
                pushValue(new StackValue(null, null, slots, descriptor, null), slots);
            } else if (opcode == Opcodes.PUTFIELD) {
                pop(Type.getType(descriptor).getSize());
                pop(1);
            } else if (opcode == Opcodes.PUTSTATIC) {
                pop(Type.getType(descriptor).getSize());
            } else {
                stack.clear();
            }
        }

        @Override
        public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
            // 호출 시점의 인자 리터럴만 기록하고 반환값의 내용은 추정하지 않음
            List<StackValue> arguments = arguments(descriptor);
            List<String> argumentLiterals = new ArrayList<>();
            List<String> primitiveConstants = new ArrayList<>();
            for (StackValue argument : arguments) {
                argumentLiterals.add(argument.literal());
                primitiveConstants.add(argument.primitiveConstant());
            }
            StackValue receiver = opcode == Opcodes.INVOKESTATIC ? StackValue.unknown(1) : popValue(1);
            int callOccurrence = occurrence++;
            calls.add(new MethodCall(codeLocation, owner, name, descriptor, argumentLiterals, callOccurrence));
            callSites.add(new CallSite(codeLocation, owner, name, descriptor, argumentLiterals,
                    primitiveConstants, receiver.declaredType(), receiver.origin(), callOccurrence));
            Type returnType = Type.getReturnType(descriptor);
            if (!returnType.equals(Type.VOID_TYPE)) {
                InvocationOrigin origin = new InvocationOrigin(owner, name, descriptor,
                        argumentLiterals, primitiveConstants, callOccurrence);
                pushValue(new StackValue(null, null, returnType.getSize(), returnType.getDescriptor(), origin),
                        returnType.getSize());
            }
        }

        @Override
        public void visitInvokeDynamicInsn(
                String name, String descriptor, org.objectweb.asm.Handle bootstrapMethodHandle,
                Object... bootstrapMethodArguments) {
            arguments(descriptor);
            Type returnType = Type.getReturnType(descriptor);
            if (!returnType.equals(Type.VOID_TYPE)) {
                pushValue(StackValue.unknown(returnType.getSize()), returnType.getSize());
            }
        }

        @Override
        public void visitTryCatchBlock(org.objectweb.asm.Label start, org.objectweb.asm.Label end,
                                       org.objectweb.asm.Label handler, String type) {
            exceptionHandlers.add(handler);
        }

        @Override
        public void visitMultiANewArrayInsn(String descriptor, int dims) {
            pop(dims);
            stack.push(StackValue.unknown(1));
        }

        private List<StackValue> arguments(String descriptor) {
            List<Type> types = java.util.Arrays.asList(Type.getArgumentTypes(descriptor));
            List<StackValue> values = new ArrayList<>();
            for (int i = types.size() - 1; i >= 0; i--) {
                values.add(popValue(types.get(i).getSize()));
            }
            java.util.Collections.reverse(values);
            return values;
        }

        private StackValue popValue() {
            return stack.isEmpty() ? StackValue.unknown(1) : stack.pop();
        }

        private StackValue popValue(int slots) {
            StackValue value = popValue();
            return value.slots() == slots ? value : StackValue.unknown(slots);
        }

        private void pushValue(StackValue value, int slots) {
            stack.push(new StackValue(value.literal(), value.primitiveConstant(), slots,
                    value.declaredType(), value.origin()));
        }

        private void pushPrimitiveConstant(int value, int slots, String descriptor) {
            pushValue(new StackValue(null, Integer.toString(value), slots, descriptor, null), slots);
        }

        private void pop(int slots) {
            int remaining = slots;
            while (remaining > 0 && !stack.isEmpty()) {
                StackValue value = stack.pop();
                if (value.slots() > remaining) {
                    stack.clear();
                    return;
                }
                remaining -= value.slots();
            }
        }

        private void swap() {
            if (stack.size() < 2) {
                stack.clear();
                return;
            }
            StackValue first = stack.pop();
            StackValue second = stack.pop();
            if (first.slots() != 1 || second.slots() != 1) {
                stack.clear();
                return;
            }
            stack.push(first);
            stack.push(second);
        }

        private void binary(int valueSlots, int resultSlots) {
            pop(valueSlots);
            pop(valueSlots);
            pushValue(StackValue.unknown(resultSlots), resultSlots);
        }

        private void shift(int valueSlots) {
            pop(1);
            pop(valueSlots);
            pushValue(StackValue.unknown(valueSlots), valueSlots);
        }

        private void unary(int valueSlots, int resultSlots) {
            pop(valueSlots);
            pushValue(StackValue.unknown(resultSlots), resultSlots);
        }

        private void compare(int valueSlots) {
            pop(valueSlots);
            pop(valueSlots);
            pushValue(StackValue.unknown(1), 1);
        }

        private void arrayLoad(int valueSlots) {
            pop(1);
            pop(1);
            pushValue(StackValue.unknown(valueSlots), valueSlots);
        }

        private void arrayStore(int valueSlots) {
            pop(valueSlots);
            pop(1);
            pop(1);
        }

        private void popCategoryTwo() {
            StackValue value = popValue();
            if (value.slots() == 1 && popValue().slots() != 1) {
                stack.clear();
            }
        }

        private void duplicate() {
            StackValue value = popValue();
            if (value.slots() != 1) {
                stack.clear();
                return;
            }
            stack.push(value);
            stack.push(value);
        }

        private void duplicateUnderOne() {
            StackValue first = popValue();
            StackValue second = popValue();
            if (first.slots() != 1 || second.slots() != 1) {
                stack.clear();
                return;
            }
            stack.push(first);
            stack.push(second);
            stack.push(first);
        }

        private void duplicateUnderTwo() {
            StackValue first = popValue();
            StackValue second = popValue();
            if (first.slots() != 1) {
                stack.clear();
                return;
            }
            if (second.slots() == 2) {
                stack.push(first);
                stack.push(second);
                stack.push(first);
                return;
            }
            StackValue third = popValue();
            if (second.slots() != 1 || third.slots() != 1) {
                stack.clear();
                return;
            }
            stack.push(first);
            stack.push(third);
            stack.push(second);
            stack.push(first);
        }

        private void duplicateTwo() {
            StackValue first = popValue();
            if (first.slots() == 2) {
                stack.push(first);
                stack.push(first);
                return;
            }
            StackValue second = popValue();
            if (first.slots() != 1 || second.slots() != 1) {
                stack.clear();
                return;
            }
            stack.push(second);
            stack.push(first);
            stack.push(second);
            stack.push(first);
        }

        private void duplicateTwoUnderOne() {
            StackValue first = popValue();
            StackValue second = popValue();
            if (first.slots() == 2 && second.slots() == 1) {
                stack.push(first);
                stack.push(second);
                stack.push(first);
                return;
            }
            StackValue third = popValue();
            if (first.slots() != 1 || second.slots() != 1 || third.slots() != 1) {
                stack.clear();
                return;
            }
            stack.push(second);
            stack.push(first);
            stack.push(third);
            stack.push(second);
            stack.push(first);
        }

        private void duplicateTwoUnderTwo() {
            StackValue first = popValue();
            StackValue second = popValue();
            if (first.slots() == 2) {
                if (second.slots() == 2) {
                    stack.push(first);
                    stack.push(second);
                    stack.push(first);
                    return;
                }
                StackValue third = popValue();
                if (second.slots() != 1 || third.slots() != 1) {
                    stack.clear();
                    return;
                }
                stack.push(first);
                stack.push(third);
                stack.push(second);
                stack.push(first);
                return;
            }
            StackValue third = popValue();
            if (first.slots() != 1) {
                stack.clear();
                return;
            }
            if (second.slots() == 2) {
                if (third.slots() != 1) {
                    stack.clear();
                    return;
                }
                stack.push(first);
                stack.push(third);
                stack.push(second);
                stack.push(first);
                return;
            }
            if (second.slots() != 1) {
                stack.clear();
                return;
            }
            if (third.slots() == 2) {
                stack.push(second);
                stack.push(first);
                stack.push(third);
                stack.push(second);
                stack.push(first);
                return;
            }
            StackValue fourth = popValue();
            if (third.slots() != 1 || fourth.slots() != 1) {
                stack.clear();
                return;
            }
            stack.push(second);
            stack.push(first);
            stack.push(fourth);
            stack.push(third);
            stack.push(second);
            stack.push(first);
        }

        private void storeLocal(int index, StackValue value) {
            clearLocal(index);
            if (value.slots() == 2) {
                clearLocal(index + 1);
            }
            locals.put(index, value);
        }

        private void clearLocal(int index) {
            StackValue value = locals.remove(index);
            if (value != null && value.slots() == 2) {
                locals.remove(index + 1);
            }
            StackValue previous = locals.get(index - 1);
            if (previous != null && previous.slots() == 2) {
                locals.remove(index - 1);
            }
        }
    }
}
