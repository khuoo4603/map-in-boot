package com.mapinboot.starter.snapshot;

import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.snapshot.Snapshot;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureAssembler;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.opentest4j.TestAbortedException;
import org.slf4j.LoggerFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LocalSnapshotStoreIntegrationTest {
    @TempDir
    Path tempDirectory;

    @Test
    void savesAndRestoresSnapshotFromAnotherStoreInstance() throws Exception {
        SnapshotJsonCodec codec = new SnapshotJsonCodec();
        LocalSnapshotStore store = store(codec, 7);
        Snapshot source = snapshot(Instant.parse("2026-10-31T00:00:00Z"), AnalysisStatus.READY, "/one");

        Optional<Snapshot> saved = store.save(source, true);
        Files.writeString(tempDirectory.resolve("unmanaged.json"), "not a snapshot");
        Files.writeString(tempDirectory.resolve(".snapshot-test.tmp"), "partial");

        Optional<Snapshot> restored = new LocalSnapshotStore(tempDirectory, 7, codec).loadLatest("service");

        assertTrue(saved.isPresent());
        assertEquals(source.snapshotId(), saved.get().snapshotId());
        assertEquals(source.evidenceDisplayCodes(), saved.get().evidenceDisplayCodes());
        assertTrue(restored.isPresent());
        assertEquals(source, restored.get());
        assertTrue(new LocalSnapshotStore(tempDirectory, 7, codec).loadLatest("other-service").isEmpty());
        assertEquals(1, managedFiles().size(), managedFiles()::toString);
    }

    @Test
    void loadingDoesNotCreateMissingDirectory() throws Exception {
        Path missing = tempDirectory.resolve("missing");

        assertTrue(new LocalSnapshotStore(missing, 7, new SnapshotJsonCodec()).loadLatest("service").isEmpty());
        assertFalse(Files.exists(missing));
    }

    @Test
    void sameFingerprintUpdatesLastSnapshotWithoutAddingHistory() throws Exception {
        LocalSnapshotStore store = store(new SnapshotJsonCodec(), 7);
        Snapshot first = snapshot(Instant.parse("2026-10-30T00:00:00Z"), AnalysisStatus.READY, "/one");
        Snapshot latest = withEvidenceSummary(withApplicationVersion(
                snapshot(Instant.parse("2026-10-31T00:00:00Z"), AnalysisStatus.READY, "/one"), "latest-version"),
                "latest-evidence");

        store.save(first, true);
        Snapshot persisted = store.save(latest, true).orElseThrow();

        assertEquals(first.snapshotId(), persisted.snapshotId());
        assertEquals(latest.capturedAt(), persisted.capturedAt());
        assertEquals(latest.evidenceDisplayCodes(), persisted.evidenceDisplayCodes());
        assertEquals("latest-version", store.loadLatest("service").orElseThrow().applicationVersion());
        assertEquals("latest-evidence", store.loadLatest("service").orElseThrow().evidence().get(0).summary());
        assertEquals(latest.evidenceDisplayCodes(), store.loadLatest("service").orElseThrow().evidenceDisplayCodes());
        assertEquals(1, managedFiles().size());
        assertEquals(latest.capturedAt(), store.loadLatest("service").orElseThrow().capturedAt());
    }

    @Test
    void concurrentSameFingerprintSavesReturnLatestPersistedSnapshot() throws Exception {
        LocalSnapshotStore initialStore = store(new SnapshotJsonCodec(), 7);
        Snapshot previous = snapshot(Instant.parse("2026-10-30T00:00:00Z"), AnalysisStatus.READY, "/one");
        initialStore.save(previous, true);

        CountDownLatch firstReadEntered = new CountDownLatch(1);
        CountDownLatch releaseFirstRead = new CountDownLatch(1);
        AtomicInteger activeReads = new AtomicInteger();
        AtomicInteger maximumConcurrentReads = new AtomicInteger();
        SnapshotJsonCodec pausingCodec = new PausingReadSnapshotJsonCodec(
                firstReadEntered, releaseFirstRead, activeReads, maximumConcurrentReads);
        Instant olderTime = Instant.parse("2026-10-31T00:00:00Z");
        Snapshot older = snapshot(olderTime, AnalysisStatus.READY, "/one");
        Snapshot newer = snapshot(Instant.parse("2026-11-01T00:00:00Z"), AnalysisStatus.READY, "/one");
        LocalSnapshotStore olderStore = store(pausingCodec, 7);
        LocalSnapshotStore newerStore = store(pausingCodec, 7);
        var executor = Executors.newFixedThreadPool(2);

        try {
            var olderSave = executor.submit(() -> olderStore.save(older, true));
            assertTrue(firstReadEntered.await(2, TimeUnit.SECONDS));
            var newerSave = executor.submit(() -> newerStore.save(newer, true));
            Thread.sleep(150);
            assertEquals(1, maximumConcurrentReads.get(), "동일 저장소 읽기·정리 임계 구역은 겹치지 않아야 합니다.");
            releaseFirstRead.countDown();

            Snapshot olderResult = olderSave.get(3, TimeUnit.SECONDS).orElseThrow();
            Snapshot newerResult = newerSave.get(3, TimeUnit.SECONDS).orElseThrow();
            Snapshot persisted = initialStore.loadLatest("service").orElseThrow();

            assertEquals(newer.capturedAt(), newerResult.capturedAt());
            assertEquals(older.capturedAt(), olderResult.capturedAt());
            assertEquals(newer.capturedAt(), persisted.capturedAt());
            assertEquals(previous.snapshotId(), olderResult.snapshotId());
            assertEquals(1, managedFiles().size());
        } finally {
            releaseFirstRead.countDown();
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
        }
    }

    @Test
    void delayedOlderSameFingerprintSaveCannotReplaceNewerSnapshot() throws Exception {
        CountDownLatch olderEncodeStarted = new CountDownLatch(1);
        CountDownLatch releaseOlderEncode = new CountDownLatch(1);
        SnapshotJsonCodec pausingCodec = new SnapshotJsonCodec() {
            @Override
            public String encode(Snapshot value) {
                if ("older-context".equals(value.instanceId())) {
                    olderEncodeStarted.countDown();
                    try {
                        if (!releaseOlderEncode.await(3, TimeUnit.SECONDS)) {
                            throw new IllegalStateException("오래된 Snapshot 인코딩 대기 시간 초과");
                        }
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException("오래된 Snapshot 인코딩 대기 중 중단", exception);
                    }
                }
                return super.encode(value);
            }
        };
        LocalSnapshotStore olderStore = store(pausingCodec, 7);
        LocalSnapshotStore newerStore = store(new SnapshotJsonCodec(), 7);
        Snapshot older = withInstanceId(
                snapshot(Instant.parse("2026-11-01T00:00:00Z"), AnalysisStatus.READY, "/same"), "older-context");
        Snapshot newer = withEvidenceSummary(withApplicationVersion(withInstanceId(
                snapshot(Instant.parse("2026-11-02T00:00:00Z"), AnalysisStatus.READY, "/same"), "newer-context"),
                "newer-version"), "newer-evidence");
        var executor = Executors.newSingleThreadExecutor();

        try {
            var olderSave = executor.submit(() -> olderStore.save(older, true));
            assertTrue(olderEncodeStarted.await(2, TimeUnit.SECONDS));

            Snapshot newerResult = newerStore.save(newer, true).orElseThrow();
            releaseOlderEncode.countDown();
            Snapshot olderResult = olderSave.get(3, TimeUnit.SECONDS).orElseThrow();
            Snapshot persisted = newerStore.loadLatest("service").orElseThrow();

            assertEquals(newer.capturedAt(), newerResult.capturedAt());
            assertEquals(newer.instanceId(), newerResult.instanceId());
            assertEquals(newer.snapshotId(), olderResult.snapshotId());
            assertEquals(newer.capturedAt(), persisted.capturedAt());
            assertEquals(newer.instanceId(), persisted.instanceId());
            assertEquals("newer-version", persisted.applicationVersion());
            assertEquals("newer-evidence", persisted.evidence().get(0).summary());
            assertEquals(1, managedFiles().size());
        } finally {
            releaseOlderEncode.countDown();
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
        }
    }

    @Test
    void cleanupFailureDoesNotReturnSnapshotRemovedDuringCleanup() throws Exception {
        Path directory = tempDirectory.resolve("cleanup-removal");
        SnapshotJsonCodec codec = new SnapshotJsonCodec() {
            @Override
            public Snapshot decode(String json) {
                try (var files = Files.list(directory)) {
                    for (Path file : files.toList()) {
                        if (file.getFileName().toString().startsWith("snapshot-")) {
                            Files.deleteIfExists(file);
                        }
                    }
                } catch (java.io.IOException exception) {
                    throw new IllegalStateException(exception);
                }
                throw new IllegalStateException("cleanup failure test");
            }
        };
        LocalSnapshotStore store = new LocalSnapshotStore(directory, 7, codec);

        Optional<Snapshot> saved = store.save(snapshot(Instant.now(), AnalysisStatus.READY, "/cleanup"), true);

        assertTrue(saved.isEmpty());
        try (var files = Files.list(directory)) {
            assertTrue(files.noneMatch(file -> file.getFileName().toString().startsWith("snapshot-")));
        }
    }

    @Test
    void changedFingerprintCreatesNewHistory() throws Exception {
        LocalSnapshotStore store = store(new SnapshotJsonCodec(), 7);
        Instant reference = Instant.now();

        store.save(snapshot(reference.minus(1, ChronoUnit.DAYS), AnalysisStatus.READY, "/one"), true);
        Snapshot changed = snapshot(reference, AnalysisStatus.READY, "/two");
        store.save(changed, true);

        assertEquals(2, managedFiles().size());
        assertEquals(changed.snapshotId(), store.loadLatest("service").orElseThrow().snapshotId());
    }

    @Test
    void saveReusesExistingDecodedSnapshotsDuringPostWriteCleanup() throws Exception {
        AtomicInteger decodeCalls = new AtomicInteger();
        SnapshotJsonCodec codec = new SnapshotJsonCodec() {
            @Override
            public Snapshot decode(String json) {
                decodeCalls.incrementAndGet();
                return super.decode(json);
            }
        };
        LocalSnapshotStore store = store(codec, 7);
        Instant reference = Instant.now();
        store.save(snapshot(reference.minus(1, ChronoUnit.DAYS), AnalysisStatus.READY, "/one"), true);
        decodeCalls.set(0);
        Snapshot changed = snapshot(reference, AnalysisStatus.READY, "/two");

        Snapshot persisted = store.save(changed, true).orElseThrow();

        assertEquals(changed.snapshotId(), persisted.snapshotId());
        assertEquals(2, decodeCalls.get());
        assertEquals(2, managedFiles().size());
    }

    @Test
    void partialResultDoesNotOverwriteCompletedSnapshotAndFirstPartialIsAllowed() throws Exception {
        LocalSnapshotStore store = store(new SnapshotJsonCodec(), 7);
        Snapshot complete = snapshot(Instant.parse("2026-10-30T00:00:00Z"), AnalysisStatus.READY, "/one");
        Snapshot partial = snapshot(Instant.parse("2026-10-31T00:00:00Z"), AnalysisStatus.PARTIAL, "/two");

        store.save(complete, true);
        Optional<Snapshot> preserved = store.save(partial, false);

        assertEquals(complete.snapshotId(), preserved.orElseThrow().snapshotId());
        assertEquals(1, managedFiles().size());

        Path firstPartialDirectory = tempDirectory.resolve("first-partial");
        LocalSnapshotStore firstPartialStore = new LocalSnapshotStore(firstPartialDirectory, 7, new SnapshotJsonCodec());
        assertEquals(partial.snapshotId(), firstPartialStore.save(partial, false).orElseThrow().snapshotId());
        assertEquals(1, fileCount(firstPartialDirectory));
    }

    @Test
    void partialResultDoesNotReuseSnapshotFromAnotherSdkVersion() throws Exception {
        LocalSnapshotStore store = store(new SnapshotJsonCodec(), 7);
        Instant capturedAt = Instant.now();
        Snapshot previous = withSdkVersion(snapshot(
                capturedAt.minus(1, ChronoUnit.DAYS), AnalysisStatus.READY, "/previous"), "0.1.0-SNAPSHOT");
        Snapshot current = withSdkVersion(snapshot(
                capturedAt, AnalysisStatus.PARTIAL, "/current"), "0.1.2-SNAPSHOT");

        store.save(previous, true);
        Snapshot persisted = store.save(current, false).orElseThrow();

        assertEquals(current.snapshotId(), persisted.snapshotId());
        assertEquals(current.snapshotId(), store.loadLatest("service").orElseThrow().snapshotId());
        assertEquals(2, managedFiles().size());
        assertTrue(managedFiles().stream().anyMatch(path -> {
            try {
                return Files.readString(path).contains(previous.snapshotId());
            } catch (Exception exception) {
                throw new AssertionError(exception);
            }
        }));
    }

    @Test
    void partialResultDoesNotReuseSnapshotFromAnotherRuntime() throws Exception {
        LocalSnapshotStore store = store(new SnapshotJsonCodec(), 7);
        Instant capturedAt = Instant.now();
        Snapshot previous = withRuntimeServer(
                snapshot(capturedAt.minus(1, ChronoUnit.DAYS), AnalysisStatus.READY, "/previous"),
                "MOCK", "org.springframework.mock.web.MockServletContext");
        Snapshot current = withRuntimeServer(
                snapshot(capturedAt, AnalysisStatus.PARTIAL, "/current"),
                "TOMCAT", "org.apache.catalina.core.StandardContext");

        store.save(previous, true);
        Snapshot persisted = store.save(current, false).orElseThrow();

        assertEquals(current.snapshotId(), persisted.snapshotId());
        assertEquals(current.snapshotId(), store.loadLatest("service").orElseThrow().snapshotId());
        assertEquals(2, managedFiles().size());
    }

    @Test
    void corruptedNewestSnapshotFallsBackToValidOlderSnapshot() throws Exception {
        LocalSnapshotStore store = store(new SnapshotJsonCodec(), 7);
        Instant reference = Instant.now();
        Snapshot older = snapshot(reference.minus(1, ChronoUnit.DAYS), AnalysisStatus.READY, "/one");
        Snapshot newest = snapshot(reference, AnalysisStatus.READY, "/two");

        store.save(older, true);
        store.save(newest, true);
        Path newestFile = null;
        for (Path path : managedFiles()) {
            if (Files.readString(path).contains(newest.snapshotId())) {
                newestFile = path;
                break;
            }
        }
        assertNotNull(newestFile);
        Files.writeString(newestFile, "{broken-json");

        Logger logger = (Logger) LoggerFactory.getLogger(LocalSnapshotStore.class);
        Level previousLevel = logger.getLevel();
        boolean previousAdditive = logger.isAdditive();
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        try {
            appender.setContext(logger.getLoggerContext());
            appender.start();
            logger.addAppender(appender);
            logger.setLevel(Level.WARN);
            logger.setAdditive(false);

            Map<ErrorCode, Integer> diagnostics = new java.util.HashMap<>();
            Snapshot restored = store.loadLatestWithDiagnostics("service",
                    (code, count) -> diagnostics.merge(code, count, Integer::sum)).orElseThrow();

            assertEquals(older.snapshotId(), restored.snapshotId());
            assertEquals(Map.of(ErrorCode.INVALID_SNAPSHOT, 1), diagnostics);
            assertTrue(appender.list.isEmpty());

            assertEquals(older.snapshotId(), store.loadLatest("service").orElseThrow().snapshotId());
            assertEquals(1, appender.list.size());
            assertTrue(appender.list.get(0).getFormattedMessage().contains(ErrorCode.INVALID_SNAPSHOT.getCode()));
            assertTrue(appender.list.get(0).getFormattedMessage().startsWith("[Map in Boot]"));
            assertFalse(appender.list.get(0).getFormattedMessage().contains(newestFile.toString()));
        } finally {
            logger.detachAppender(appender);
            appender.stop();
            logger.setLevel(previousLevel);
            logger.setAdditive(previousAdditive);
        }
    }

    @Test
    void unsupportedSchemaIsReportedSeparately() throws Exception {
        Snapshot unsupported = snapshot(Instant.parse("2026-10-31T00:00:00Z"), AnalysisStatus.READY, "/one");
        String schemaThree = new SnapshotJsonCodec().encode(unsupported)
                .replace("\"schemaVersion\":\"3\"", "\"schemaVersion\":\"4\"");
        Files.createDirectories(tempDirectory);
        Files.writeString(tempDirectory.resolve("snapshot-11111111-1111-1111-1111-111111111111.json"),
                schemaThree);

        MapInBootException exception = assertThrows(MapInBootException.class,
                () -> new LocalSnapshotStore(tempDirectory, 7, new SnapshotJsonCodec()).loadLatest("service"));

        assertEquals(ErrorCode.UNSUPPORTED_SCHEMA, exception.getErrorCode());
    }

    @Test
    void countsMixedReadFailuresByTheCurrentFileError() throws Exception {
        Path directory = tempDirectory.resolve("mixed-errors");
        Files.createDirectories(directory);
        Snapshot source = snapshot(Instant.parse("2026-10-31T00:00:00Z"), AnalysisStatus.READY, "/one");
        SnapshotJsonCodec codec = new SnapshotJsonCodec();
        String unsupported = codec.encode(source).replace("\"schemaVersion\":\"3\"", "\"schemaVersion\":\"4\"");
        Path first = directory.resolve("snapshot-11111111-1111-1111-1111-111111111111.json");
        Path second = directory.resolve("snapshot-22222222-2222-2222-2222-222222222222.json");
        Path valid = directory.resolve("snapshot-33333333-3333-3333-3333-333333333333.json");
        Files.writeString(first, codec.encode(source));
        Files.writeString(second, codec.encode(source));
        Files.writeString(valid, codec.encode(source));

        Path unsupportedPath = first;
        Path nonRegularPath = second;
        for (int attempt = 0; attempt < 8; attempt++) {
            List<Path> order = managedReadOrder(directory).stream()
                    .filter(path -> path.equals(first) || path.equals(second))
                    .toList();
            unsupportedPath = order.get(0);
            nonRegularPath = order.get(1);
            replaceWithFile(unsupportedPath, unsupported);
            replaceWithDirectory(nonRegularPath);
            List<Path> finalOrder = managedReadOrder(directory).stream()
                    .filter(path -> path.equals(first) || path.equals(second))
                    .toList();
            if (finalOrder.get(0).equals(unsupportedPath)) {
                break;
            }
        }
        List<Path> finalErrorOrder = managedReadOrder(directory).stream()
                .filter(path -> path.equals(first) || path.equals(second))
                .toList();
        assertEquals(unsupportedPath, finalErrorOrder.get(0), "파일 시스템 오류 순서를 결정적으로 구성");

        Map<ErrorCode, Integer> issueCounts = new java.util.EnumMap<>(ErrorCode.class);
        Optional<Snapshot> loaded = new LocalSnapshotStore(directory, 7, codec)
                .loadLatestWithDiagnostics("service", (code, count) -> issueCounts.merge(code, count, Integer::sum));

        assertTrue(loaded.isPresent());
        assertEquals(1, issueCounts.get(ErrorCode.UNSUPPORTED_SCHEMA));
        assertEquals(1, issueCounts.get(ErrorCode.SNAPSHOT_READ_FAILED));
    }

    private List<Path> managedReadOrder(Path directory) throws Exception {
        try (var paths = Files.newDirectoryStream(directory, "snapshot-*.json")) {
            return java.util.stream.StreamSupport.stream(paths.spliterator(), false).toList();
        }
    }

    private void replaceWithFile(Path path, String content) throws Exception {
        if (Files.exists(path)) {
            Files.delete(path);
        }
        Files.writeString(path, content);
    }

    private void replaceWithDirectory(Path path) throws Exception {
        if (Files.exists(path)) {
            Files.delete(path);
        }
        Files.createDirectory(path);
    }

    @Test
    void refusesManagedSnapshotSymlinkWithoutReadingItsTarget() throws Exception {
        Path outside = tempDirectory.resolve("outside.json");
        String outsideContents = new SnapshotJsonCodec().encode(
                snapshot(Instant.now(), AnalysisStatus.READY, "/outside"));
        Files.writeString(outside, outsideContents);
        Files.createDirectories(tempDirectory.resolve("snapshots"));
        Path link = tempDirectory.resolve("snapshots")
                .resolve("snapshot-11111111-1111-1111-1111-111111111111.json");
        try {
            Files.createSymbolicLink(link, outside);
        } catch (UnsupportedOperationException | java.io.IOException | SecurityException exception) {
            throw new TestAbortedException("현재 파일시스템에서 Symbolic Link 생성이 불가", exception);
        }

        MapInBootException exception = assertThrows(MapInBootException.class,
                () -> new LocalSnapshotStore(tempDirectory.resolve("snapshots"), 7,
                        new SnapshotJsonCodec()).loadLatest("service"));

        assertEquals(ErrorCode.SNAPSHOT_READ_FAILED, exception.getErrorCode());
        assertEquals(outsideContents, Files.readString(outside));
    }

    @Test
    void refusesTransactionLockSymlinkWithoutTouchingItsTarget() throws Exception {
        Path directory = tempDirectory.resolve("lock-symlink");
        Path outside = tempDirectory.resolve("outside-lock-target.txt");
        Files.createDirectories(directory);
        Files.writeString(outside, "preserve-target");
        try {
            Files.createSymbolicLink(directory.resolve(".mapinboot-snapshot-store.lock"), outside);
        } catch (UnsupportedOperationException | java.io.IOException | SecurityException exception) {
            throw new TestAbortedException("현재 파일시스템에서 Symbolic Link 생성이 불가", exception);
        }

        MapInBootException exception = assertThrows(MapInBootException.class,
                () -> new LocalSnapshotStore(directory, 7, new SnapshotJsonCodec()).loadLatest("service"));

        assertEquals(ErrorCode.SNAPSHOT_READ_FAILED, exception.getErrorCode());
        assertEquals("preserve-target", Files.readString(outside));
    }

    @Test
    void saveRejectsUnsupportedSchema() {
        Snapshot source = snapshot(Instant.now(), AnalysisStatus.READY, "/one");
        Snapshot unsupported = new Snapshot(source.snapshotId(), source.capturedAt(), "4", source.sdkVersion(),
                source.serviceId(), source.instanceId(), source.applicationVersion(), source.graphFingerprint(),
                source.nodes(), source.edges(), source.evidence(), source.findings(), source.analysisStatus(),
                source.evidenceDisplayCodes(), source.runtimeArchitecture());

        MapInBootException exception = assertThrows(MapInBootException.class,
                () -> store(new SnapshotJsonCodec(), 7).save(unsupported, true));

        assertEquals(ErrorCode.UNSUPPORTED_SCHEMA, exception.getErrorCode());
    }

    @Test
    void saveRejectsCompleteFlagWhenAnalysisStatusIsEmpty() {
        Snapshot source = snapshot(Instant.now(), AnalysisStatus.READY, "/one");
        Snapshot withoutStatus = new Snapshot(source.snapshotId(), source.capturedAt(), source.schemaVersion(),
                source.sdkVersion(), source.serviceId(), source.instanceId(), source.applicationVersion(),
                source.graphFingerprint(), source.nodes(), source.edges(), source.evidence(), source.findings(), Map.of(),
                source.evidenceDisplayCodes(), source.runtimeArchitecture());

        MapInBootException exception = assertThrows(MapInBootException.class,
                () -> store(new SnapshotJsonCodec(), 7).save(withoutStatus, true));

        assertEquals(ErrorCode.INVALID_SNAPSHOT, exception.getErrorCode());
    }

    @Test
    void retentionExpiryUsesConfiguredDayBoundary() throws Exception {
        for (int retentionDays : List.of(1, 7, 90)) {
            Path directory = tempDirectory.resolve("expiry-" + retentionDays);
            LocalSnapshotStore store = new LocalSnapshotStore(directory, retentionDays, new SnapshotJsonCodec());
            Snapshot old = snapshot(Instant.now().minus(retentionDays + 1L, ChronoUnit.DAYS),
                    AnalysisStatus.READY, "/old-" + retentionDays);
            Snapshot latest = snapshot(Instant.now(), AnalysisStatus.READY, "/latest-" + retentionDays);

            store.save(old, true);
            store.save(latest, true);

            try (var paths = Files.list(directory)) {
                assertEquals(1, paths.filter(path -> path.getFileName().toString()
                        .matches("snapshot-[0-9a-fA-F-]{36}\\.json")).count());
            }
            assertEquals(latest.snapshotId(), store.loadLatest("service").orElseThrow().snapshotId());
        }
    }

    @Test
    void writeFailureUsesSnapshotWriteErrorWithoutCreatingManagedFile() throws Exception {
        Path file = tempDirectory.resolve("not-a-directory");
        Files.writeString(file, "existing");
        LocalSnapshotStore store = new LocalSnapshotStore(file, 7, new SnapshotJsonCodec());

        MapInBootException exception = assertThrows(MapInBootException.class,
                () -> store.save(snapshot(Instant.now(), AnalysisStatus.READY, "/one"), true));

        assertEquals(ErrorCode.SNAPSHOT_WRITE_FAILED, exception.getErrorCode());
        assertTrue(Files.isRegularFile(file));
        assertFalse(Files.exists(file.resolve("snapshot-any.json")));
    }

    private LocalSnapshotStore store(SnapshotJsonCodec codec, int retentionDays) {
        return new LocalSnapshotStore(tempDirectory, retentionDays, codec);
    }

    private List<Path> managedFiles() throws Exception {
        try (var paths = Files.list(tempDirectory)) {
            return paths.filter(path -> path.getFileName().toString().matches("snapshot-[0-9a-fA-F-]{36}\\.json"))
                    .toList();
        }
    }

    private long fileCount(Path directory) throws Exception {
        try (var paths = Files.list(directory)) {
            return paths.filter(path -> path.getFileName().toString()
                    .matches("snapshot-[0-9a-fA-F-]{36}\\.json")).count();
        }
    }

    private Snapshot snapshot(Instant capturedAt, AnalysisStatus status, String path) {
        Evidence evidence = new Evidence("evidence-" + path, EvidenceSource.RUNTIME, "runtime", "Endpoint");
        Fact fact = new Fact("fact-" + path, "ENDPOINT_MAPPING", "endpoint-" + path,
                Map.of("httpMethod", "GET", "path", path, "handler", "Handler#handle"), List.of(evidence.id()));
        CollectionReport collection = new CollectionReport(List.of(fact), List.of(evidence),
                Map.of("collector", status), List.of());
        Relation relation = new Relation("relation-" + path, fact.subjectKey(), "Handler#handle", EdgeType.FLOWS_TO,
                Map.of("flowKind", "HANDLER"), Confidence.CONFIRMED, List.of(evidence.id()));
        AnalysisReport analysis = new AnalysisReport(collection, List.of(relation), List.of(evidence),
                Map.of("analyzer", status), List.of());
        Snapshot assembled = new SnapshotAssembler(List.of(), "test")
                .assemble(analysis, "service", "instance", "test", com.mapinboot.core.snapshot.runtime.RuntimeArchitectureAssembler.unknown());
        return new Snapshot(assembled.snapshotId(), capturedAt, assembled.schemaVersion(), assembled.sdkVersion(),
                assembled.serviceId(), assembled.instanceId(), assembled.applicationVersion(), assembled.graphFingerprint(),
                assembled.nodes(), assembled.edges(), assembled.evidence(), assembled.findings(), assembled.analysisStatus(),
                assembled.evidenceDisplayCodes(), assembled.runtimeArchitecture());
    }

    private Snapshot withApplicationVersion(Snapshot snapshot, String applicationVersion) {
        return new Snapshot(snapshot.snapshotId(), snapshot.capturedAt(), snapshot.schemaVersion(), snapshot.sdkVersion(),
                snapshot.serviceId(), snapshot.instanceId(), applicationVersion, snapshot.graphFingerprint(),
                snapshot.nodes(), snapshot.edges(), snapshot.evidence(), snapshot.findings(), snapshot.analysisStatus(),
                snapshot.evidenceDisplayCodes(), snapshot.runtimeArchitecture());
    }

    private Snapshot withInstanceId(Snapshot snapshot, String instanceId) {
        return new Snapshot(snapshot.snapshotId(), snapshot.capturedAt(), snapshot.schemaVersion(), snapshot.sdkVersion(),
                snapshot.serviceId(), instanceId, snapshot.applicationVersion(), snapshot.graphFingerprint(),
                snapshot.nodes(), snapshot.edges(), snapshot.evidence(), snapshot.findings(), snapshot.analysisStatus(),
                snapshot.evidenceDisplayCodes(), snapshot.runtimeArchitecture());
    }

    private Snapshot withSdkVersion(Snapshot snapshot, String sdkVersion) {
        return new Snapshot(snapshot.snapshotId(), snapshot.capturedAt(), snapshot.schemaVersion(), sdkVersion,
                snapshot.serviceId(), snapshot.instanceId(), snapshot.applicationVersion(), snapshot.graphFingerprint(),
                snapshot.nodes(), snapshot.edges(), snapshot.evidence(), snapshot.findings(), snapshot.analysisStatus(),
                snapshot.evidenceDisplayCodes(), snapshot.runtimeArchitecture());
    }

    private Snapshot withRuntimeServer(Snapshot snapshot, String serverKind, String serverClassName) {
        RuntimeArchitecture current = snapshot.runtimeArchitecture();
        RuntimeArchitecture.RuntimeEnvironment environment = new RuntimeArchitecture.RuntimeEnvironment(
                RuntimeArchitecture.WebApplicationType.SERVLET, serverKind, serverClassName,
                RuntimeArchitecture.DeploymentMode.EMBEDDED, Map.of());
        RuntimeArchitecture changed = new RuntimeArchitecture(environment, current.components(),
                current.relationships(), current.coverage(), current.evidence(), "pending");
        changed = new RuntimeArchitecture(changed.environment(), changed.components(), changed.relationships(),
                changed.coverage(), changed.evidence(), RuntimeArchitectureAssembler.fingerprint(changed));
        return new Snapshot(snapshot.snapshotId(), snapshot.capturedAt(), snapshot.schemaVersion(), snapshot.sdkVersion(),
                snapshot.serviceId(), snapshot.instanceId(), snapshot.applicationVersion(), snapshot.graphFingerprint(),
                snapshot.nodes(), snapshot.edges(), snapshot.evidence(), snapshot.findings(), snapshot.analysisStatus(),
                snapshot.evidenceDisplayCodes(), changed);
    }

    private Snapshot withEvidenceSummary(Snapshot snapshot, String summary) {
        Evidence existing = snapshot.evidence().get(0);
        Evidence updated = new Evidence(existing.id(), existing.source(), existing.location(), summary);
        return new Snapshot(snapshot.snapshotId(), snapshot.capturedAt(), snapshot.schemaVersion(), snapshot.sdkVersion(),
                snapshot.serviceId(), snapshot.instanceId(), snapshot.applicationVersion(), snapshot.graphFingerprint(),
                snapshot.nodes(), snapshot.edges(), List.of(updated), snapshot.findings(), snapshot.analysisStatus(),
                snapshot.evidenceDisplayCodes(), snapshot.runtimeArchitecture());
    }

    private static final class PausingReadSnapshotJsonCodec extends SnapshotJsonCodec {
        private final CountDownLatch readEntered;
        private final CountDownLatch releaseRead;
        private final AtomicInteger activeReads;
        private final AtomicInteger maximumConcurrentReads;
        private final AtomicBoolean pauseNextRead = new AtomicBoolean(true);

        private PausingReadSnapshotJsonCodec(
                CountDownLatch readEntered,
                CountDownLatch releaseRead,
                AtomicInteger activeReads,
                AtomicInteger maximumConcurrentReads) {
            this.readEntered = readEntered;
            this.releaseRead = releaseRead;
            this.activeReads = activeReads;
            this.maximumConcurrentReads = maximumConcurrentReads;
        }

        @Override
        public Snapshot decode(String json) {
            int active = activeReads.incrementAndGet();
            maximumConcurrentReads.accumulateAndGet(active, Math::max);
            try {
                if (pauseNextRead.compareAndSet(true, false)) {
                    readEntered.countDown();
                    if (!releaseRead.await(3, TimeUnit.SECONDS)) {
                        throw new IllegalStateException("Snapshot 읽기 대기 시간 초과");
                    }
                }
                return super.decode(json);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Snapshot 읽기 대기 중 중단", exception);
            } finally {
                activeReads.decrementAndGet();
            }
        }
    }
}
