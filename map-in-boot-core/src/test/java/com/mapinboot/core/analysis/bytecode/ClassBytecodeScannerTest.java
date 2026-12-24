package com.mapinboot.core.analysis.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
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
    void combinedScanOpensClassResourceOnceAndMatchesStandaloneResults() throws Exception {
        CountingLoader loader = countingLoader();
        Class<?> fixture = loader.defineFixture();

        ClassBytecodeScanner.CombinedScanResult combined = ClassBytecodeScanner.scanCombined(fixture);

        assertEquals(1, loader.resourceOpens.get());
        loader.resourceOpens.set(0);
        assertEquals(ClassBytecodeScanner.scan(fixture), combined.simple());
        assertEquals(ClassBytecodeScanner.scanDetailed(fixture), combined.detailed());
        assertEquals(2, loader.resourceOpens.get(), "기존 단일 projection API는 각각 독립적으로 동작해야 합니다.");
    }

    @Test
    void executionScopeReusesResultsAndClearsThemAfterSuccessFailureAndNesting() throws Exception {
        CountingLoader loader = countingLoader();
        Class<?> fixture = loader.defineFixture();

        ClassBytecodeScanner.withExecutionScope(() -> {
            ClassBytecodeScanner.scan(fixture);
            ClassBytecodeScanner.scanDetailed(fixture);
            ClassBytecodeScanner.scanCombined(fixture);
            assertEquals(1, loader.resourceOpens.get());
            ClassBytecodeScanner.withExecutionScope(() -> {
                ClassBytecodeScanner.scan(fixture);
                return null;
            });
            ClassBytecodeScanner.scanDetailed(fixture);
            assertEquals(2, loader.resourceOpens.get(), "중첩 scope는 독립 실행 후 바깥 결과 복원");
            return null;
        });

        ClassBytecodeScanner.scan(fixture);
        assertEquals(3, loader.resourceOpens.get(), "정상 종료 후 결과가 유지되지 않아야 합니다.");
        assertThrows(IllegalStateException.class, () -> ClassBytecodeScanner.withExecutionScope(() -> {
            ClassBytecodeScanner.scan(fixture);
            throw new IllegalStateException("scope failure");
        }));
        ClassBytecodeScanner.scanDetailed(fixture);
        assertEquals(5, loader.resourceOpens.get(), "예외 종료 후 ThreadLocal 결과가 정리되어야 합니다.");
    }

    @Test
    void concurrentExecutionScopesKeepClassScansIsolated() throws Exception {
        CountingLoader loader = countingLoader();
        Class<?> fixture = loader.defineFixture();
        CountDownLatch scopesReady = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<?> first = executor.submit(() -> scanAtBarrier(fixture, scopesReady, release));
            Future<?> second = executor.submit(() -> scanAtBarrier(fixture, scopesReady, release));
            scopesReady.await();
            release.countDown();
            first.get();
            second.get();
        } finally {
            executor.shutdownNow();
        }
        assertEquals(2, loader.resourceOpens.get(), "동시 실행마다 독립된 scan 결과를 가져야 합니다.");
    }

    @Test
    void collectionProviderSharesScansAcrossAdaptersAndStartsFreshOnNextExecution() throws Exception {
        CountingLoader loader = countingLoader();
        Class<?> fixture = loader.defineFixture();
        com.mapinboot.core.collection.CollectorAdapter first = scanningAdapter("scan-a", fixture);
        com.mapinboot.core.collection.CollectorAdapter second = scanningAdapter("scan-b", fixture);
        com.mapinboot.core.collection.CollectionProvider provider = new com.mapinboot.core.collection.CollectionProvider();
        com.mapinboot.core.collection.model.CollectionContext context =
                new com.mapinboot.core.collection.model.CollectionContext(null, "service", "instance");

        provider.execute(context, java.util.List.of(first, second));
        assertEquals(1, loader.resourceOpens.get(), "Provider 실행 안의 Adapter는 같은 scan을 공유해야 합니다.");
        provider.execute(context, java.util.List.of(first, second));
        assertEquals(2, loader.resourceOpens.get(), "다음 Provider 실행은 새 scan을 수행해야 합니다.");
    }

    private void scanAtBarrier(Class<?> fixture, CountDownLatch scopesReady, CountDownLatch release) {
        ClassBytecodeScanner.withExecutionScope(() -> {
            scopesReady.countDown();
            try {
                release.await();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(exception);
            }
            ClassBytecodeScanner.scan(fixture);
            ClassBytecodeScanner.scanDetailed(fixture);
            return null;
        });
    }

    private com.mapinboot.core.collection.CollectorAdapter scanningAdapter(String id, Class<?> fixture) {
        return new com.mapinboot.core.collection.AbstractCollectorAdapter(id, id, java.util.Set.of()) {
            @Override
            public com.mapinboot.core.collection.model.CollectionResult collect(
                    com.mapinboot.core.collection.model.CollectionContext context) {
                ClassBytecodeScanner.scan(fixture);
                return new com.mapinboot.core.collection.model.CollectionResult(
                        id(), java.util.List.of(), java.util.List.of(),
                        com.mapinboot.core.common.status.AnalysisStatus.READY, java.util.List.of());
            }
        };
    }

    private CountingLoader countingLoader() throws Exception {
        String resourceName = ClassBytecodeScannerTest.class.getName().replace('.', '/') + ".class";
        byte[] bytes;
        try (InputStream input = ClassBytecodeScannerTest.class.getClassLoader().getResourceAsStream(resourceName)) {
            bytes = input.readAllBytes();
        }
        return new CountingLoader(resourceName, bytes);
    }

    private static final class CountingLoader extends ClassLoader {
        private final String resourceName;
        private final byte[] bytes;
        private final AtomicInteger resourceOpens = new AtomicInteger();

        private CountingLoader(String resourceName, byte[] bytes) {
            super(ClassBytecodeScannerTest.class.getClassLoader());
            this.resourceName = resourceName;
            this.bytes = bytes;
        }

        private Class<?> defineFixture() {
            return defineClass(ClassBytecodeScannerTest.class.getName(), bytes, 0, bytes.length);
        }

        @Override
        public InputStream getResourceAsStream(String name) {
            if (resourceName.equals(name)) {
                resourceOpens.incrementAndGet();
                return new ByteArrayInputStream(bytes);
            }
            return super.getResourceAsStream(name);
        }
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
        ClassBytecodeScanner.CombinedScanResult combined = ClassBytecodeScanner.scanCombined(fixture);

        assertNotNull(result.diagnostic());
        assertTrue(result.calls().isEmpty());
        assertTrue(result.literalReturns().isEmpty());
        assertEquals(result.diagnostic(), combined.simple().diagnostic());
        assertEquals(result.diagnostic(), combined.detailed().diagnostic());
        assertTrue(combined.detailed().calls().isEmpty());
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
