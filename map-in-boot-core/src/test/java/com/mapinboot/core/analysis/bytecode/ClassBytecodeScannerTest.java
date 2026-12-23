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
}
