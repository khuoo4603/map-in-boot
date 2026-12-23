package com.mapinboot.core.analysis.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.junit.jupiter.api.Test;

class ClassBytecodeScannerTest {
    @Test
    void scansOneSelectedClassAndKeepsLiteralOnItsCallSite() {
        ClassBytecodeScanner.ScanResult result = ClassBytecodeScanner.scan(ClassBytecodeScannerTest.class);

        assertNull(result.diagnostic());
        ClassBytecodeScanner.MethodCall call = result.calls().stream()
                .filter(item -> item.name().equals("consume") && item.codeLocation().contains("#scanTarget()V"))
                .findFirst()
                .orElseThrow();
        assertEquals("logical-view", call.argumentLiteral(0));
        ClassBytecodeScanner.LiteralReturn literalReturn = result.literalReturns().stream()
                .filter(item -> item.codeLocation().contains("#literalView()Ljava/lang/String;"))
                .findFirst()
                .orElseThrow();
        assertEquals("orders", literalReturn.value());
        assertFalse(result.literalReturns().stream()
                .anyMatch(item -> item.codeLocation().contains("#dynamicView(Ljava/lang/String;)Ljava/lang/String;")));
    }

    @Test
    void detailedScanPreservesPrimitiveConstantsAndStraightLineReceiverOrigin() {
        ClassBytecodeScanner.DetailedScanResult result = ClassBytecodeScanner.scanDetailed(DetailedFixture.class);

        assertNull(result.diagnostic());
        ClassBytecodeScanner.CallSite forward = result.calls().stream()
                .filter(call -> call.name().equals("forward"))
                .findFirst().orElseThrow();
        assertEquals("dispatch", forward.receiverOrigin().name());
        assertEquals("/literal-target", forward.receiverOrigin().argumentLiterals().get(0));
        assertEquals("1", result.calls().stream()
                .filter(call -> call.name().equals("session"))
                .findFirst().orElseThrow().primitiveArgumentConstant(0));
    }

    @Test
    void detailedScanClearsReceiverOriginAtBranchJoin() {
        ClassBytecodeScanner.DetailedScanResult result = ClassBytecodeScanner.scanDetailed(DetailedFixture.class);

        ClassBytecodeScanner.CallSite forward = result.calls().stream()
                .filter(call -> call.codeLocation().contains("#branchDispatch("))
                .filter(call -> call.name().equals("forward"))
                .findFirst().orElseThrow();
        assertNull(forward.receiverOrigin());
    }

    @Test
    void unsupportedClassResourceReturnsDiagnosticWithoutLeakingParserFailure() {
        String name = "com/mapinboot/core/analysis/bytecode/UnsupportedResourceFixture";
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);
        writer.visitEnd();
        byte[] valid = writer.toByteArray();
        byte[] unsupported = valid.clone();
        unsupported[6] = 0x7f;
        unsupported[7] = 0x7f;
        class FixtureLoader extends ClassLoader {
            FixtureLoader() {
                super(ClassBytecodeScannerTest.class.getClassLoader());
            }

            Class<?> defineFixture() {
                return defineClass(name.replace('/', '.'), valid, 0, valid.length);
            }

            @Override
            public InputStream getResourceAsStream(String resourceName) {
                if ((name + ".class").equals(resourceName)) {
                    return new ByteArrayInputStream(unsupported);
                }
                return super.getResourceAsStream(resourceName);
            }
        }
        Class<?> fixture = new FixtureLoader().defineFixture();

        ClassBytecodeScanner.ScanResult result = ClassBytecodeScanner.scan(fixture);

        assertNotNull(result.diagnostic());
        assertTrue(result.calls().isEmpty());
        assertTrue(result.literalReturns().isEmpty());
    }

    private static void scanTarget() {
        consume("logical-view");
    }

    private static void consume(String value) {
    }

    private static String literalView() {
        return "orders";
    }

    private static String dynamicView(String suffix) {
        return "orders/" + suffix;
    }

    private static final class DetailedFixture {
        void straightLine(DispatchProvider provider) {
            Dispatcher dispatcher = provider.dispatch("/literal-target");
            dispatcher.forward();
            provider.session(true);
        }

        void branchDispatch(DispatchProvider provider, boolean selected) {
            Dispatcher dispatcher;
            if (selected) {
                dispatcher = provider.dispatch("/first");
            } else {
                dispatcher = provider.dispatch("/second");
            }
            dispatcher.forward();
        }
    }

    private interface DispatchProvider {
        Dispatcher dispatch(String target);

        Object session(boolean create);
    }

    private interface Dispatcher {
        void forward();
    }
}
