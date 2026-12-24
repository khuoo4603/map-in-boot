package com.mapinboot.starter.bootstrap;

import com.mapinboot.core.analysis.AbstractAnalysisAdapter;
import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisResult;
import com.mapinboot.core.collection.AbstractCollectorAdapter;
import com.mapinboot.core.collection.CollectionProvider;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.snapshot.Snapshot;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.finding.FindingEvaluator;
import com.mapinboot.core.finding.FindingEvaluation;
import com.mapinboot.core.finding.Finding;
import com.mapinboot.starter.autoconfigure.MapInBootAutoConfiguration;
import com.mapinboot.starter.autoconfigure.MapInBootProperties;
import com.mapinboot.starter.snapshot.LocalSnapshotStore;
import com.mapinboot.starter.snapshot.SnapshotJsonCodec;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.time.Duration;
import java.time.Instant;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executor;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.info.BuildProperties;
import org.springframework.beans.BeanWrapper;
import org.springframework.beans.BeanWrapperImpl;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.env.MapPropertySource;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockServletContext;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MapInBootBootstrapTest {
    @TempDir
    Path tempDirectory;

    @Test
    void disabledConfigurationDoesNotCreateBootstrapOrExecutor() {
        try (AnnotationConfigApplicationContext context = context(Map.of("mapinboot.enabled", "false"))) {
            assertFalse(context.containsBean("mapInBootBootstrap"));
            assertFalse(context.containsBean("mapInBootExecutor"));
            assertFalse(context.containsBean("localSnapshotStore"));
            MapInBootProperties properties = context.getBean(MapInBootProperties.class);
            assertTrue(properties.getWeb().isEnabled());
            assertTrue(context.getBeansOfType(
                    com.mapinboot.starter.web.api.StatusController.class).isEmpty());
        }
    }

    @Test
    void explicitSdkDisableWinsWhenWebIsExplicitlyEnabled() {
        try (AnnotationConfigApplicationContext context = context(Map.of(
                "mapinboot.enabled", "false", "mapinboot.web.enabled", "true"))) {
            assertTrue(context.getBean(MapInBootProperties.class).getWeb().isEnabled());
            assertFalse(context.containsBean("mapInBootBootstrap"));
            assertFalse(context.containsBean("mapInBootExecutor"));
            assertTrue(context.getBeansOfType(
                    com.mapinboot.starter.web.api.StatusController.class).isEmpty());
        }
    }

    @Test
    void invalidPropertiesPreventApplicationStartup() {
        assertInvalidProperties(Map.of("mapinboot.web.required-role", ""));
        assertInvalidProperties(Map.of("mapinboot.snapshot.retention-days", "0"));
        assertInvalidProperties(Map.of("mapinboot.snapshot.retention-days", "91"));
        assertInvalidProperties(Map.of("mapinboot.snapshot.directory", " "));
        assertInvalidProperties(Map.of("mapinboot.snapshot.directory", "\u0000"));
        assertInvalidProperties(Map.of("mapinboot.web.login.session-timeout", "0s"));
    }

    @Test
    void sessionTimeoutMustFitAbsoluteExpiryInstant() {
        MapInBootProperties properties = new MapInBootProperties();
        properties.getWeb().getLogin().setSessionTimeout(Duration.ofSeconds(Long.MAX_VALUE));

        MapInBootException exception = assertThrows(MapInBootException.class, properties::afterPropertiesSet);

        assertEquals(ErrorCode.INVALID_CONFIG, exception.getErrorCode());
    }

    @Test
    void propertiesBindDefaultsAndRetentionBoundaries() {
        try (AnnotationConfigApplicationContext defaultContext = contextWithoutTempDirectory(Map.of());
             AnnotationConfigApplicationContext minimumContext = contextWithoutTempDirectory(Map.of("mapinboot.snapshot.retention-days", "1"));
             AnnotationConfigApplicationContext maximumContext = contextWithoutTempDirectory(Map.of("mapinboot.snapshot.retention-days", "90"))) {
            assertTrue(defaultContext.getBean(MapInBootProperties.class).isEnabled());
            assertTrue(defaultContext.getBean(MapInBootProperties.class).getWeb().isEnabled());
            assertEquals("MAP_IN_BOOT_ADMIN", defaultContext.getBean(MapInBootProperties.class).getWeb().getRequiredRole());
            assertEquals("./mapinboot-data/snapshots",
                    defaultContext.getBean(MapInBootProperties.class).getSnapshot().getDirectory());
            assertEquals(7, defaultContext.getBean(MapInBootProperties.class).getSnapshot().getRetentionDays());
            assertEquals(1, minimumContext.getBean(MapInBootProperties.class).getSnapshot().getRetentionDays());
            assertEquals(90, maximumContext.getBean(MapInBootProperties.class).getSnapshot().getRetentionDays());
        }
    }

    @Test
    void authConfigurationBindsDefaultAndExplicitModes() {
        try (AnnotationConfigApplicationContext defaultContext = contextWithoutTempDirectory(Map.of());
             AnnotationConfigApplicationContext explicitContext = contextWithoutTempDirectory(Map.of(
                     "mapinboot.web.auth-mode", "NONE",
                     "mapinboot.web.login.password", "test-secret",
                     "mapinboot.web.login.session-timeout", "45m"))) {
            MapInBootProperties defaultProperties = defaultContext.getBean(MapInBootProperties.class);
            BeanWrapper defaultWeb = new BeanWrapperImpl(defaultProperties.getWeb());
            assertTrue(defaultWeb.isReadableProperty("authMode"));
            assertTrue(defaultWeb.isReadableProperty("authModeConfigured"));
            assertTrue(defaultWeb.isReadableProperty("login.sessionTimeout"));
            assertTrue(defaultWeb.isReadableProperty("login.password"));
            assertEquals("HOST", defaultWeb.getPropertyValue("authMode").toString());
            assertFalse((boolean) defaultWeb.getPropertyValue("authModeConfigured"));
            assertEquals(Duration.ofMinutes(30), defaultWeb.getPropertyValue("login.sessionTimeout"));
            assertNull(defaultWeb.getPropertyValue("login.password"));

            BeanWrapper explicitWeb = new BeanWrapperImpl(
                    explicitContext.getBean(MapInBootProperties.class).getWeb());
            assertEquals("NONE", explicitWeb.getPropertyValue("authMode").toString());
            assertTrue((boolean) explicitWeb.getPropertyValue("authModeConfigured"));
            assertEquals(Duration.ofMinutes(45), explicitWeb.getPropertyValue("login.sessionTimeout"));
            assertEquals("test-secret", explicitWeb.getPropertyValue("login.password"));
        }
    }

    @Test
    void executorShutsDownWhenApplicationContextCloses() {
        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigApplicationContext context = context(Map.of())) {
            ExecutorService executor = context.getBean("mapInBootExecutor", ExecutorService.class);
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            context.publishEvent(readyEvent(context));
            await(() -> logs.events().stream().anyMatch(event ->
                    event.getFormattedMessage().contains("분석 완료")) || bootstrap.failureCode() != null);
            int eventCountBeforeClose = logs.events().size();

            context.close();

            assertEquals(eventCountBeforeClose, logs.events().size());
            assertTrue(executor.isShutdown());
            assertTrue(executor.isTerminated());
        }
    }

    @Test
    void closingContextInterruptsActiveAnalysisWithoutLateSnapshotWrite() throws Exception {
        Path snapshots = tempDirectory.resolve("closing-analysis");
        AnnotationConfigApplicationContext context = context(Map.of(
                "spring.application.name", "closing-analysis",
                "mapinboot.snapshot.directory", snapshots.toString()),
                BlockingAnalysisConfiguration.class, HostExecutorConfiguration.class);
        ExecutorService executor = context.getBean("mapInBootExecutor", ExecutorService.class);
        ExecutorService hostExecutor = context.getBean("hostExecutor", ExecutorService.class);
        MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
        BlockingCollector collector = context.getBean(BlockingCollector.class);
        ClassLoader hostClassLoader = hostExecutor.submit(
                () -> Thread.currentThread().getContextClassLoader()).get(1, TimeUnit.SECONDS);

        try {
            context.publishEvent(readyEvent(context));
            assertTrue(collector.started.await(2, TimeUnit.SECONDS));

            long start = System.nanoTime();
            context.close();
            long closeMillis = Duration.ofNanos(System.nanoTime() - start).toMillis();

            assertTrue(closeMillis < 2500, "활성 분석 종료 대기가 제한 시간 안에 끝나야 합니다.");
            assertTrue(collector.interrupted.await(1, TimeUnit.SECONDS));
            assertTrue(collector.interruptPreserved());
            assertTrue(executor.isTerminated());
            assertNull(bootstrap.snapshot());
            assertFalse(Files.exists(snapshots), "종료된 Context의 Snapshot 저장소가 생성되지 않아야 합니다.");
            assertFalse(hostExecutor.isShutdown());
            assertEquals("host-ready", hostExecutor.submit(() -> "host-ready").get(1, TimeUnit.SECONDS));
            assertSame(hostClassLoader, hostExecutor.submit(
                    () -> Thread.currentThread().getContextClassLoader()).get(1, TimeUnit.SECONDS));
        } finally {
            collector.release.countDown();
            if (context.isActive()) {
                context.close();
            }
            hostExecutor.shutdownNow();
        }
    }

    @Test
    void interruptingActiveAnalysisPublishesFailureAndKeepsPriorSnapshot() throws Exception {
        Path snapshots = tempDirectory.resolve("interrupted-analysis");
        String serviceId = "interrupted-analysis";
        String previousSnapshotId;
        try (AnnotationConfigApplicationContext previous = context(Map.of(
                "spring.application.name", serviceId,
                "mapinboot.snapshot.directory", snapshots.toString()), ReadyAdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = previous.getBean(MapInBootBootstrap.class);
            previous.publishEvent(readyEvent(previous));
            await(() -> bootstrap.persistedSnapshot() != null);
            previousSnapshotId = bootstrap.persistedSnapshot().snapshotId();
        }

        AnnotationConfigApplicationContext context = context(Map.of(
                "spring.application.name", serviceId,
                "mapinboot.snapshot.directory", snapshots.toString()), BlockingAnalysisConfiguration.class);
        BlockingCollector collector = context.getBean(BlockingCollector.class);
        MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
        try {
            context.publishEvent(readyEvent(context));
            assertTrue(collector.started.await(2, TimeUnit.SECONDS));
            assertEquals(previousSnapshotId, bootstrap.persistedSnapshot().snapshotId());

            collector.interruptWorker();
            assertTrue(collector.interrupted.await(1, TimeUnit.SECONDS));
            await(() -> "FAILED".equals(bootstrap.executionPhase()));

            assertTrue(collector.interruptPreserved());
            assertEquals(ErrorCode.ADAPTER_FAILED.getCode(), bootstrap.failureCode());
            assertEquals(previousSnapshotId, bootstrap.persistedSnapshot().snapshotId());
            assertNull(bootstrap.snapshot());
        } finally {
            collector.release.countDown();
            if (context.isActive()) {
                context.close();
            }
        }
    }

    @Test
    void closeImmediatelyBeforeSnapshotSavePreventsLatePublication() throws Exception {
        Path snapshots = tempDirectory.resolve("close-before-save");
        AnnotationConfigApplicationContext context = context(Map.of(
                "spring.application.name", "close-before-save",
                "mapinboot.snapshot.directory", snapshots.toString()), PausingCodecConfiguration.class,
                ReadyAdapterConfiguration.class);
        PausingSnapshotJsonCodec codec = context.getBean(PausingSnapshotJsonCodec.class);
        ExecutorService executor = context.getBean("mapInBootExecutor", ExecutorService.class);
        MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);

        try {
            context.publishEvent(readyEvent(context));
            assertTrue(codec.entered.await(2, TimeUnit.SECONDS));
            context.close();
            assertTrue(codec.interrupted.await(1, TimeUnit.SECONDS));
            codec.release.countDown();

            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            assertNull(bootstrap.snapshot());
            assertFalse(Files.exists(snapshots));
        } finally {
            codec.release.countDown();
            if (context.isActive()) context.close();
        }
    }

    @Test
    void closeDuringAtomicSnapshotSaveFinishesTheStartedWrite() throws Exception {
        Path snapshots = tempDirectory.resolve("close-during-save");
        AnnotationConfigApplicationContext context = context(Map.of(
                "spring.application.name", "close-during-save",
                "mapinboot.snapshot.directory", snapshots.toString()), BlockingSaveConfiguration.class,
                ReadyAdapterConfiguration.class);
        BlockingSaveSnapshotStore store = context.getBean(BlockingSaveSnapshotStore.class);
        ExecutorService executor = context.getBean("mapInBootExecutor", ExecutorService.class);
        MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);

        try {
            context.publishEvent(readyEvent(context));
            assertTrue(store.saveStarted.await(2, TimeUnit.SECONDS));
            assertNotNull(bootstrap.snapshot());
            assertNull(bootstrap.persistedSnapshot());

            long closeStarted = System.nanoTime();
            context.close();
            long closeMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - closeStarted);
            assertTrue(closeMillis < 3_000, "close took " + closeMillis + " ms");
            assertTrue(store.interrupted.await(1, TimeUnit.SECONDS));
            assertFalse(executor.isTerminated());
            store.release.countDown();

            assertTrue(store.saveCompleted.await(2, TimeUnit.SECONDS));
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            assertNull(bootstrap.persistedSnapshot(), "닫힌 Context는 늦은 저장 결과를 상태로 게시하지 않아야 합니다.");
            assertEquals(bootstrap.snapshot().snapshotId(),
                    store.loadLatest("close-during-save").orElseThrow().snapshotId());
            assertEquals(1, fileCount(snapshots));
        } finally {
            store.release.countDown();
            if (context.isActive()) context.close();
        }
    }

    @Test
    void olderContextSaveCannotReplaceNewerSameServiceSnapshot() throws Exception {
        Path snapshots = tempDirectory.resolve("context-save-generation");
        Map<String, Object> properties = Map.of(
                "spring.application.name", "context-save-generation",
                "mapinboot.snapshot.directory", snapshots.toString(),
                "mapinboot.test.endpoint-path", "/test/older-context");
        AnnotationConfigApplicationContext olderContext = context(
                properties, BlockingSaveConfiguration.class, ReadyAdapterConfiguration.class);
        BlockingSaveSnapshotStore blockingStore = olderContext.getBean(BlockingSaveSnapshotStore.class);
        ExecutorService olderExecutor = olderContext.getBean("mapInBootExecutor", ExecutorService.class);
        MapInBootBootstrap olderBootstrap = olderContext.getBean(MapInBootBootstrap.class);
        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO)) {
            try {
                olderContext.publishEvent(readyEvent(olderContext));
                assertTrue(blockingStore.saveStarted.await(2, TimeUnit.SECONDS));
                Snapshot olderSnapshot = olderBootstrap.snapshot();
                assertNotNull(olderSnapshot);

                olderContext.close();
                assertTrue(blockingStore.interrupted.await(1, TimeUnit.SECONDS));
                assertFalse(olderExecutor.isTerminated());

                try (AnnotationConfigApplicationContext newerContext = context(
                        Map.of(
                                "spring.application.name", "context-save-generation",
                                "mapinboot.snapshot.directory", snapshots.toString(),
                                "mapinboot.test.endpoint-path", "/test/newer-context"),
                        ReadyAdapterConfiguration.class)) {
                    MapInBootBootstrap newerBootstrap = newerContext.getBean(MapInBootBootstrap.class);
                    newerContext.publishEvent(readyEvent(newerContext));
                    await(() -> newerBootstrap.snapshot() != null
                            && newerBootstrap.persistedSnapshot() != null
                            && !"ANALYZING".equals(newerBootstrap.executionPhase()));
                    Snapshot newerSnapshot = newerBootstrap.snapshot();
                    assertNotEquals(olderSnapshot.graphFingerprint(), newerSnapshot.graphFingerprint());
                    assertEquals(olderSnapshot.runtimeArchitecture().architectureFingerprint(),
                            newerSnapshot.runtimeArchitecture().architectureFingerprint());

                    blockingStore.release.countDown();
                    assertTrue(blockingStore.saveCompleted.await(2, TimeUnit.SECONDS));
                    assertTrue(olderExecutor.awaitTermination(2, TimeUnit.SECONDS));

                    Snapshot persisted = newerContext.getBean(LocalSnapshotStore.class)
                            .loadLatest("context-save-generation").orElseThrow();
                    assertEquals(newerSnapshot.instanceId(), persisted.instanceId());
                    assertEquals(newerSnapshot.capturedAt(), persisted.capturedAt());
                    MapInBootBootstrap.StatusView statusView = newerBootstrap.statusView();
                    assertEquals("COMPLETED", statusView.executionPhase());
                    assertEquals(newerSnapshot.snapshotId(), statusView.snapshot().snapshotId());
                    assertEquals(newerSnapshot.snapshotId(), statusView.persistedSnapshot().snapshotId());
                    assertNull(olderBootstrap.persistedSnapshot());
                    assertEquals(1, logs.events().stream()
                            .filter(event -> event.getFormattedMessage().contains("분석 완료"))
                            .count(), "닫힌 Context의 늦은 작업은 완료 로그를 추가하지 않아야 합니다.");
                }
            } finally {
                blockingStore.release.countDown();
                if (olderContext.isActive()) olderContext.close();
            }
        }
    }

    @Test
    void delayedOlderSameFingerprintContextSaveKeepsNewerCurrentAndPersistedSnapshot() throws Exception {
        Path snapshots = tempDirectory.resolve("same-fingerprint-context-save");
        Map<String, Object> properties = Map.of(
                "spring.application.name", "same-fingerprint-context-save",
                "mapinboot.snapshot.directory", snapshots.toString(),
                "mapinboot.test.endpoint-path", "/test/same-context");
        AnnotationConfigApplicationContext olderContext = context(
                properties, BlockingSaveConfiguration.class, ReadyAdapterConfiguration.class);
        BlockingSaveSnapshotStore blockingStore = olderContext.getBean(BlockingSaveSnapshotStore.class);
        MapInBootBootstrap olderBootstrap = olderContext.getBean(MapInBootBootstrap.class);

        try {
            olderContext.publishEvent(readyEvent(olderContext));
            assertTrue(blockingStore.saveStarted.await(2, TimeUnit.SECONDS));
            Snapshot olderSnapshot = olderBootstrap.snapshot();
            assertNotNull(olderSnapshot);

            try (AnnotationConfigApplicationContext newerContext = context(
                    properties, ReadyAdapterConfiguration.class)) {
                MapInBootBootstrap newerBootstrap = newerContext.getBean(MapInBootBootstrap.class);
                newerContext.publishEvent(readyEvent(newerContext));
                await(() -> newerBootstrap.snapshot() != null
                        && newerBootstrap.persistedSnapshot() != null
                        && !"ANALYZING".equals(newerBootstrap.executionPhase()));
                Snapshot newerSnapshot = newerBootstrap.snapshot();

                assertEquals(olderSnapshot.graphFingerprint(), newerSnapshot.graphFingerprint());
                assertEquals(olderSnapshot.runtimeArchitecture().architectureFingerprint(),
                        newerSnapshot.runtimeArchitecture().architectureFingerprint());
                assertTrue(newerSnapshot.capturedAt().isAfter(olderSnapshot.capturedAt()));
                assertFalse(olderSnapshot.instanceId().equals(newerSnapshot.instanceId()));

                blockingStore.release.countDown();
                assertTrue(blockingStore.saveCompleted.await(2, TimeUnit.SECONDS));
                await(() -> olderBootstrap.persistedSnapshot() != null
                        && !"ANALYZING".equals(olderBootstrap.executionPhase()));

                Snapshot persisted = newerContext.getBean(LocalSnapshotStore.class)
                        .loadLatest("same-fingerprint-context-save").orElseThrow();
                assertEquals(newerSnapshot.instanceId(), persisted.instanceId());
                assertEquals(newerSnapshot.capturedAt(), persisted.capturedAt());
                assertEquals(newerSnapshot.snapshotId(), persisted.snapshotId());
                assertEquals(newerSnapshot.snapshotId(), olderBootstrap.persistedSnapshot().snapshotId());
                MapInBootBootstrap.StatusView statusView = newerBootstrap.statusView();
                assertEquals(newerSnapshot.snapshotId(), statusView.snapshot().snapshotId());
                assertEquals(newerSnapshot.instanceId(), statusView.snapshot().instanceId());
                assertEquals(newerSnapshot.snapshotId(), statusView.persistedSnapshot().snapshotId());
                assertEquals("COMPLETED", statusView.executionPhase());
            }
        } finally {
            blockingStore.release.countDown();
            if (olderContext.isActive()) olderContext.close();
        }
    }

    @Test
    void nonCooperativeCollectorCannotPublishAfterBoundedContextClose() throws Exception {
        Path snapshots = tempDirectory.resolve("non-cooperative-close");
        AnnotationConfigApplicationContext context = context(Map.of(
                "spring.application.name", "non-cooperative-close",
                "mapinboot.snapshot.directory", snapshots.toString()), NonCooperativeCollectorConfiguration.class);
        NonCooperativeCollector collector = context.getBean(NonCooperativeCollector.class);
        ExecutorService executor = context.getBean("mapInBootExecutor", ExecutorService.class);
        MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);

        try {
            context.publishEvent(readyEvent(context));
            assertTrue(collector.started.await(2, TimeUnit.SECONDS));

            long start = System.nanoTime();
            context.close();
            long closeMillis = Duration.ofNanos(System.nanoTime() - start).toMillis();

            assertTrue(closeMillis < 2_500, "non-cooperative task close took " + closeMillis + " ms");
            assertTrue(collector.interrupted.await(1, TimeUnit.SECONDS));
            assertFalse(executor.isTerminated());
            collector.release.countDown();

            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS));
            assertNull(bootstrap.collectionReport());
            assertNull(bootstrap.analysisReport());
            assertNull(bootstrap.snapshot());
            assertNull(bootstrap.persistedSnapshot());
            assertNull(bootstrap.failure());
            assertFalse(Files.exists(snapshots));
        } finally {
            collector.release.countDown();
            if (context.isActive()) context.close();
        }
    }

    @Test
    void executorShutdownFromWorkerAvoidsSelfWait() throws Exception {
        try (AnnotationConfigApplicationContext context = context(Map.of())) {
            ExecutorService executor = context.getBean("mapInBootExecutor", ExecutorService.class);
            var shutdown = executor.submit(executor::shutdown);

            shutdown.get(1, TimeUnit.SECONDS);

            assertTrue(executor.awaitTermination(1, TimeUnit.SECONDS));
        }
    }

    @Test
    void executorShutdownRestoresInterruptedCallerStatus() throws Exception {
        AnnotationConfigApplicationContext context = context(Map.of(), BlockingAnalysisConfiguration.class);
        ExecutorService executor = context.getBean("mapInBootExecutor", ExecutorService.class);
        BlockingCollector collector = context.getBean(BlockingCollector.class);
        AtomicReference<Boolean> callerInterrupted = new AtomicReference<>(false);

        try {
            context.publishEvent(readyEvent(context));
            assertTrue(collector.started.await(2, TimeUnit.SECONDS));
            Thread caller = new Thread(() -> {
                Thread.currentThread().interrupt();
                executor.shutdown();
                callerInterrupted.set(Thread.currentThread().isInterrupted());
            }, "map-in-boot-interrupted-shutdown-test");
            caller.start();
            caller.join(1000);

            assertFalse(caller.isAlive());
            assertTrue(callerInterrupted.get());
            assertTrue(collector.interrupted.await(1, TimeUnit.SECONDS));
        } finally {
            collector.release.countDown();
            if (context.isActive()) context.close();
        }
    }

    @Test
    void completionUsesCollectorParticipationCapturedDuringExecution() {
        try (AnnotationConfigApplicationContext context = context(
                Map.of("spring.application.name", "single-enabled-check"), StatefulEnabledCollectorConfiguration.class)) {
            StatefulEnabledCollector collector = context.getBean(StatefulEnabledCollector.class);
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);

            context.publishEvent(readyEvent(context));
            await(() -> "COMPLETED".equals(bootstrap.executionPhase())
                    || "FAILED".equals(bootstrap.executionPhase()));

            assertEquals(1, collector.enabledCalls());
            assertEquals("COMPLETED", bootstrap.executionPhase());
            context.close();
            assertEquals("COMPLETED", bootstrap.executionPhase());
            assertNull(bootstrap.failureCode());
        }
    }

    @Test
    void bootstrapRunsOnceAfterReadyEventAndCollectsGeneralBeansWithoutWebAdapters() {
        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigApplicationContext context = context(Map.of())) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            ApplicationReadyEvent event = readyEvent(context);

            context.publishEvent(event);
            context.publishEvent(event);

            await(() -> (bootstrap.snapshot() != null
                    && "PARTIAL".equals(bootstrap.executionPhase())) || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertNotNull(bootstrap.collectionReport());
            assertNotNull(bootstrap.analysisReport());
            assertNotNull(bootstrap.snapshot());
            assertTrue(bootstrap.snapshot().nodes().isEmpty(), "내부 SDK Bean만 있는 Context는 교육 Graph가 비어야 합니다.");
            assertNull(bootstrap.persistedSnapshot(), "빈 Graph Snapshot은 저장 대상이 아닙니다.");
            assertTrue(bootstrap.collectionReport().facts().stream()
                    .anyMatch(fact -> "FRAMEWORK_OBJECT".equals(fact.type())));
            assertEquals(AnalysisStatus.READY, bootstrap.collectionReport().statusByAdapter()
                    .get("starter-bean-registration"));
            assertEquals(AnalysisStatus.READY, bootstrap.analysisReport().statusByAdapter()
                    .get("starter-bean-dependency"));
            assertTrue(bootstrap.snapshot().findings().isEmpty());
            assertEquals("PARTIAL", bootstrap.executionPhase());
            assertTrue(logs.events().stream()
                    .noneMatch(entry -> entry.getFormattedMessage().contains(ErrorCode.INVALID_CONFIG.getCode())));
        }
    }

    @Test
    void bootstrapUsesConfiguredNameBeforeMainApplicationClass() {
        assertServiceId(Map.of("spring.application.name", "configured-service"), "configured-service");
        assertServiceId(Map.of("spring.application.name", ""), TestApplication.class.getName());
    }

    @Test
    void bootstrapUsesApplicationVersionThenBuildPropertiesThenUnknown() {
        try (AnnotationConfigApplicationContext configured = context(
                Map.of("spring.application.name", "test-service", "spring.application.version", "configured-version"),
                AdapterConfiguration.class, BuildPropertiesConfiguration.class)) {
            MapInBootBootstrap bootstrap = configured.getBean(MapInBootBootstrap.class);
            configured.publishEvent(readyEvent(configured));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);
            assertNull(bootstrap.failure());
            assertEquals("configured-version", bootstrap.snapshot().applicationVersion());
        }

        try (AnnotationConfigApplicationContext buildInfo = context(
                Map.of("spring.application.name", "test-service"), AdapterConfiguration.class,
                BuildPropertiesConfiguration.class)) {
            MapInBootBootstrap bootstrap = buildInfo.getBean(MapInBootBootstrap.class);
            buildInfo.publishEvent(readyEvent(buildInfo));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);
            assertNull(bootstrap.failure());
            assertEquals("build-version", bootstrap.snapshot().applicationVersion());
        }

        try (AnnotationConfigApplicationContext unknown = context(
                Map.of("spring.application.name", "test-service"), AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = unknown.getBean(MapInBootBootstrap.class);
            unknown.publishEvent(readyEvent(unknown));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);
            assertNull(bootstrap.failure());
            assertEquals("UNKNOWN", bootstrap.snapshot().applicationVersion());
        }
    }

    @Test
    void bootstrapRecordsFailureWhenNoStableServiceIdIsAvailable() {
        try (AnnotationConfigApplicationContext context = context(Map.of("spring.application.name", ""))) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);

            context.publishEvent(readyEvent(context, new SpringApplication()));
            await(() -> bootstrap.failure() != null);

            assertInstanceOf(MapInBootException.class, bootstrap.failure());
            assertNull(bootstrap.collectionReport());
            assertNull(bootstrap.analysisReport());
            assertTrue(context.isActive());
        }
    }

    @Test
    void bootstrapPreservesAdapterReportsAndDoesNotTreatProviderFailureAsCompletion() {
        try (AnnotationConfigApplicationContext context = context(
                Map.of("mapinboot.web.enabled", "false", "spring.application.name", "test-service"),
                AdapterConfiguration.class);
             AnnotationConfigApplicationContext otherContext = new AnnotationConfigApplicationContext()) {
            otherContext.refresh();
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            TestCollector collector = context.getBean(TestCollector.class);
            TestAnalyzer analyzer = context.getBean(TestAnalyzer.class);

            context.publishEvent(readyEvent(otherContext));
            context.publishEvent(readyEvent(context));
            context.publishEvent(readyEvent(context));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertEquals(1, collector.calls());
            assertEquals(1, analyzer.calls());
            assertTrue(bootstrap.collectionReport().facts().stream()
                    .anyMatch(fact -> "ENDPOINT_MAPPING".equals(fact.type()) && "endpoint".equals(fact.subjectKey())));
            assertTrue(bootstrap.collectionReport().facts().stream()
                    .anyMatch(fact -> "FRAMEWORK_OBJECT".equals(fact.type())));
            assertEquals(1, bootstrap.collectionReport().diagnostics().size());
            assertEquals(AnalysisStatus.READY,
                    bootstrap.collectionReport().statusByAdapter().get("collector"));
            assertTrue(bootstrap.analysisReport().relations().stream()
                    .anyMatch(relation -> "relation".equals(relation.id())));
            assertEquals(AnalysisStatus.PARTIAL,
                    bootstrap.analysisReport().statusByAdapter().get("analyzer"));
            assertNotNull(bootstrap.snapshot());
            assertEquals(AnalysisStatus.PARTIAL,
                    bootstrap.snapshot().analysisStatus().get("analyzer"));
        }

        try (AnnotationConfigApplicationContext context = context(Map.of(), FailingProviderConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);

            context.publishEvent(readyEvent(context));
            await(() -> bootstrap.failure() != null);

            assertInstanceOf(MapInBootException.class, bootstrap.failure());
            assertNull(bootstrap.collectionReport());
            assertNull(bootstrap.analysisReport());
            assertNull(bootstrap.snapshot());
        }
    }

    @Test
    void concurrentReadyEventsStartOneAnalysis() throws Exception {
        try (AnnotationConfigApplicationContext context = context(Map.of(), AdapterConfiguration.class)) {
            var callers = Executors.newFixedThreadPool(8);
            try {
                MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
                TestCollector collector = context.getBean(TestCollector.class);
                TestAnalyzer analyzer = context.getBean(TestAnalyzer.class);
                ApplicationReadyEvent event = readyEvent(context);
                CountDownLatch ready = new CountDownLatch(8);
                CountDownLatch start = new CountDownLatch(1);
                List<? extends java.util.concurrent.Future<?>> calls = java.util.stream.IntStream.range(0, 8)
                        .mapToObj(ignored -> callers.submit(() -> {
                            ready.countDown();
                            start.await();
                            bootstrap.onApplicationEvent(event);
                            return null;
                        })).toList();

                assertTrue(ready.await(2, TimeUnit.SECONDS));
                start.countDown();
                for (var call : calls) {
                    call.get(2, TimeUnit.SECONDS);
                }
                await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);

                assertNull(bootstrap.failure());
                assertEquals(1, collector.calls());
                assertEquals(1, analyzer.calls());
            } finally {
                callers.shutdownNow();
            }
        }
    }

    @Test
    void foreignReadyEventDoesNotConsumeOwnedContextStart() {
        try (AnnotationConfigApplicationContext context = context(Map.of(), AdapterConfiguration.class);
             AnnotationConfigApplicationContext foreignContext = new AnnotationConfigApplicationContext()) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            TestCollector collector = context.getBean(TestCollector.class);
            TestAnalyzer analyzer = context.getBean(TestAnalyzer.class);

            context.publishEvent(readyEvent(foreignContext));
            assertEquals("NOT_STARTED", bootstrap.executionPhase());
            context.publishEvent(readyEvent(context));
            context.publishEvent(readyEvent(context));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertEquals(1, collector.calls());
            assertEquals(1, analyzer.calls());
        }
    }

    @Test
    void closedContextDoesNotAcceptLateReadyEvent() {
        try (AnnotationConfigApplicationContext context = context(Map.of(), AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            TestCollector collector = context.getBean(TestCollector.class);

            context.close();
            bootstrap.onApplicationEvent(readyEvent(context));

            assertEquals("NOT_STARTED", bootstrap.executionPhase());
            assertEquals(0, collector.calls());
        }
    }

    @Test
    void acceptedReadyTaskQueuedAcrossCloseDoesNotStartAnalysis() throws Exception {
        CountDownLatch executeEntered = new CountDownLatch(1);
        CountDownLatch releaseSubmission = new CountDownLatch(1);
        AtomicReference<Runnable> queuedTask = new AtomicReference<>();
        Executor blockingSubmission = command -> {
            queuedTask.set(command);
            executeEntered.countDown();
            try {
                if (!releaseSubmission.await(2, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("Executor 등록 장벽 대기 시간 초과");
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Executor 등록 장벽 대기 중단", exception);
            }
        };

        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigApplicationContext context = context(
                     Map.of("mapinboot.web.enabled", "false"), blockingSubmission, AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            TestCollector collector = context.getBean(TestCollector.class);
            AtomicReference<RuntimeException> eventFailure = new AtomicReference<>();
            Thread readyThread = new Thread(() -> {
                try {
                    bootstrap.onApplicationEvent(readyEvent(context));
                } catch (RuntimeException exception) {
                    eventFailure.set(exception);
                }
            }, "ready-submission-race-test");

            readyThread.start();
            assertTrue(executeEntered.await(2, TimeUnit.SECONDS));
            context.close();
            releaseSubmission.countDown();
            readyThread.join(1_000);

            assertFalse(readyThread.isAlive());
            assertNull(eventFailure.get());
            assertNotNull(queuedTask.get());
            queuedTask.get().run();
            assertEquals(0, collector.calls());
            assertNull(bootstrap.snapshot());
            assertTrue(logs.events().stream().noneMatch(event ->
                    event.getFormattedMessage().contains("분석 완료")));
        } finally {
            releaseSubmission.countDown();
        }
    }

    @Test
    void rejectedReadyEventSubmissionBecomesTerminalWithoutRunningAdapters() {
        Executor rejectingExecutor = command -> {
            throw new RejectedExecutionException();
        };
        try (AnnotationConfigApplicationContext context = context(
                Map.of(), rejectingExecutor, AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);

            context.publishEvent(readyEvent(context));

            assertEquals("FAILED", bootstrap.executionPhase());
            assertEquals(ErrorCode.ADAPTER_FAILED.getCode(), bootstrap.failureCode());
            assertEquals(0, context.getBean(TestCollector.class).calls());
            assertEquals(0, context.getBean(TestAnalyzer.class).calls());
        }
    }

    @Test
    void bootstrapPreservesReportsWhenFindingEvaluationFails() {
        try (AnnotationConfigApplicationContext context = context(
                Map.of("spring.application.name", "test-service"), FailingFindingConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);

            context.publishEvent(readyEvent(context));
            await(() -> bootstrap.failure() != null);

            assertInstanceOf(MapInBootException.class, bootstrap.failure());
            assertNotNull(bootstrap.collectionReport());
            assertNotNull(bootstrap.analysisReport());
            assertNull(bootstrap.snapshot());
        }
    }

    @Test
    void bootstrapPublishesValidFindingsWithIncompleteRuleCoverage() {
        try (AnnotationConfigApplicationContext context = context(
                Map.of("spring.application.name", "test-service"), DiagnosticFindingConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);

            context.publishEvent(readyEvent(context));
            await(() -> "PARTIAL".equals(bootstrap.executionPhase()) || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertNotNull(bootstrap.collectionReport());
            assertNotNull(bootstrap.analysisReport());
            assertNotNull(bootstrap.snapshot());
            assertEquals("PARTIAL", bootstrap.executionPhase());
            assertEquals(List.of("test-finding"), bootstrap.snapshot().findings().stream()
                    .map(Finding::id).toList());
            assertEquals(AnalysisStatus.UNKNOWN,
                    bootstrap.snapshot().analysisStatus().get("finding-rule:TEST_RULE"));
            assertEquals(1, bootstrap.findingDiagnostics().size());
            assertEquals("finding-rule:TEST_RULE", bootstrap.findingDiagnostics().get(0).adapterId());
        }
    }

    @Test
    void logsExactlyTwoInfoEventsWhenWebIsDisabled() {
        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigApplicationContext context = context(
                     Map.of("mapinboot.web.enabled", "false", "spring.application.name", "test-service"),
                     ReadyAdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            context.publishEvent(readyEvent(context));
            await(() -> logs.events().stream().anyMatch(event ->
                    event.getFormattedMessage().contains("분석 완료")
                            || event.getLevel() == Level.ERROR));

            List<ILoggingEvent> info = logs.events().stream()
                    .filter(event -> event.getLevel() == Level.INFO)
                    .toList();
            assertEquals(2, info.size(), logs.events().stream()
                    .map(ILoggingEvent::getFormattedMessage).toList().toString());
            assertTrue(info.get(0).getFormattedMessage().contains("분석을 시작합니다"));
            assertTrue(info.get(1).getFormattedMessage().contains("분석 완료 | READY"));
            assertTrue(info.get(1).getFormattedMessage().contains("Node "));
            assertTrue(info.get(1).getFormattedMessage().contains("Edge "));
            assertTrue(info.get(1).getFormattedMessage().contains("Finding "));
            assertTrue(logs.events().stream().noneMatch(event -> event.getLevel() == Level.DEBUG));
            assertTrue(logs.events().stream().noneMatch(event -> event.getThrowableProxy() != null));
        }
    }

    @Test
    void logsContextAwareWebAccessPath() {
        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigWebApplicationContext context = new AnnotationConfigWebApplicationContext()) {
            context.setServletContext(new MockServletContext());
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "spring.application.name", "test-service",
                    "server.servlet.context-path", "/tenant",
                    "mapinboot.web.enabled", "true",
                    "mapinboot.snapshot.directory", tempDirectory.resolve("web-log-context").toString())));
            context.register(ReadyAdapterConfiguration.class, MapInBootAutoConfiguration.class);
            context.refresh();
            assertInstanceOf(org.springframework.web.context.WebApplicationContext.class, context);
            assertTrue(context.getEnvironment().getProperty("mapinboot.web.enabled", Boolean.class, true));
            assertEquals("/tenant", context.getEnvironment().getProperty("server.servlet.context-path"));

            SpringApplication application = new SpringApplication(TestApplication.class);
            application.setMainApplicationClass(TestApplication.class);
            context.publishEvent(new ApplicationReadyEvent(application, new String[0], context, Duration.ZERO));
            await(() -> logs.events().stream().anyMatch(event ->
                    event.getFormattedMessage().contains("분석 결과 조회")
                            || event.getLevel() == Level.ERROR));

            List<String> info = logs.events().stream()
                    .filter(event -> event.getLevel() == Level.INFO)
                    .map(ILoggingEvent::getFormattedMessage)
                    .toList();
            assertEquals(3, info.size(), info.toString());
            assertTrue(info.get(2).endsWith("/tenant/mapinboot/"));
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            assertTrue(bootstrap.collectionReport().statusByAdapter().keySet().stream()
                    .noneMatch(id -> id.toLowerCase(java.util.Locale.ROOT).contains("security")));
            assertTrue(bootstrap.analysisReport().statusByAdapter().keySet().stream()
                    .noneMatch(id -> id.toLowerCase(java.util.Locale.ROOT).contains("security")));
            assertTrue(logs.events().stream()
                    .filter(event -> event.getLevel() == Level.WARN)
                    .noneMatch(event -> event.getFormattedMessage()
                            .toLowerCase(java.util.Locale.ROOT).contains("security")));
        }
    }

    @Test
    void aggregatesPartialDiagnosticsWithoutLoggingTheirSummary() {
        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigApplicationContext context = context(
                     Map.of("mapinboot.web.enabled", "false", "spring.application.name", "test-service"),
                     AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            context.publishEvent(readyEvent(context));
            await(() -> logs.events().stream().anyMatch(event ->
                    event.getFormattedMessage().contains("분석 완료")
                            || event.getLevel() == Level.ERROR));

            List<ILoggingEvent> warnings = logs.events().stream()
                    .filter(event -> event.getLevel() == Level.WARN)
                    .toList();
            assertEquals(2, warnings.size(), logs.events().stream()
                    .map(ILoggingEvent::getFormattedMessage).toList().toString());
            assertTrue(warnings.stream().allMatch(event -> event.getFormattedMessage().startsWith("[Map in Boot]")));
            assertTrue(warnings.stream().noneMatch(event -> event.getFormattedMessage().contains("부분 확인")));
            assertTrue(logs.events().stream().filter(event -> event.getLevel() == Level.INFO).count() == 2);
        }
    }

    @Test
    void includesCoverageInFiveGroupWarningLimit() {
        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigApplicationContext context = context(
                     Map.of("mapinboot.web.enabled", "false", "spring.application.name", "test-service"),
                     ReadyAdapterConfiguration.class, ManyFailureCollectorConfiguration.class,
                     ManyCoverageFindingConfiguration.class)) {
            context.publishEvent(readyEvent(context));
            await(() -> logs.events().stream().anyMatch(event ->
                    event.getFormattedMessage().contains("분석 완료")
                            || event.getLevel() == Level.ERROR));

            List<ILoggingEvent> warnings = logs.events().stream()
                    .filter(event -> event.getLevel() == Level.WARN)
                    .toList();
            assertEquals(6, warnings.size(), warnings.stream()
                    .map(ILoggingEvent::getFormattedMessage).toList().toString());
            assertEquals(5, warnings.stream()
                    .filter(event -> !event.getFormattedMessage().contains("추가 진단")).count());
            assertEquals(1, warnings.stream()
                    .filter(event -> event.getFormattedMessage().contains("추가 진단")).count());
            List<ILoggingEvent> coverageWarnings = warnings.stream()
                    .filter(event -> event.getFormattedMessage().contains("Finding Rule 평가 범위 불완전"))
                    .toList();
            assertEquals(1, coverageWarnings.size());
            assertTrue(coverageWarnings.get(0).getFormattedMessage().contains("CHAIN_MISSING"));
            assertFalse(coverageWarnings.get(0).getFormattedMessage().contains("COVERAGE-SUMMARY-CANARY"));
            assertTrue(warnings.stream().anyMatch(event -> event.getFormattedMessage().contains("Collector 부분 실패")));
        }
    }

    @Test
    void debugTraceOmitsExceptionMessagesAndSuppressedPayloads() {
        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.DEBUG);
             AnnotationConfigApplicationContext context = context(
                     Map.of("mapinboot.web.enabled", "false", "spring.application.name", "test-service",
                             "logging.level.com.mapinboot", "DEBUG"),
                     ReadyAdapterConfiguration.class, SensitiveFindingConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            context.publishEvent(readyEvent(context));
            await(() -> logs.events().stream().anyMatch(event -> event.getLevel() == Level.ERROR)
                    && logs.events().stream().anyMatch(event -> event.getLevel() == Level.DEBUG));

            String output = logs.events().stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .reduce("", (left, right) -> left + "\n" + right);
            assertEquals(ErrorCode.ADAPTER_FAILED.getCode(), bootstrap.failureCode());
            assertTrue(output.contains("안전 진단 상세"), output);
            assertFalse(output.contains("MESSAGE-CANARY"));
            assertFalse(output.contains("CAUSE-CANARY"));
            assertFalse(output.contains("SUPPRESSED-CANARY"));
            assertFalse(output.contains("PASSWORD-CANARY"));
            assertFalse(output.contains("TOKEN-CANARY"));
            assertFalse(output.contains("SELECT-CANARY"));
            assertFalse(output.contains("SESSION-CANARY"));
            assertFalse(output.contains("PATH-CANARY"));
            assertTrue(logs.events().stream().noneMatch(event -> event.getThrowableProxy() != null));
            assertEquals(1, logs.events().stream().filter(event -> event.getLevel() == Level.ERROR).count());
            assertEquals(1, logs.events().stream().filter(event -> event.getLevel() == Level.INFO).count());
            String terminal = logs.events().stream()
                    .filter(event -> event.getLevel() == Level.ERROR)
                    .map(ILoggingEvent::getFormattedMessage)
                    .findFirst().orElseThrow();
            assertTrue(terminal.startsWith("[Map in Boot] 분석 실패"));
            assertTrue(terminal.contains(ErrorCode.ADAPTER_FAILED.getCode()));
            assertFalse(output.contains("분석 완료"));
            assertFalse(output.contains("분석 결과 조회"));
            String trace = logs.events().stream()
                    .filter(event -> event.getLevel() == Level.DEBUG)
                    .map(ILoggingEvent::getFormattedMessage)
                    .findFirst()
                    .orElseThrow();
            assertTrue(trace.lines().count() <= 40);
            assertTrue(trace.lines().filter(line -> line.startsWith("  at ")).count() <= 20);
        }
    }

    @Test
    void rootDebugDoesNotAuthorizeSdkTrace() {
        for (Map<String, Object> loggingProperties : List.<Map<String, Object>>of(
                Map.of(), Map.of("logging.level.root", "DEBUG"))) {
            Map<String, Object> properties = new HashMap<>(loggingProperties);
            properties.put("mapinboot.web.enabled", "false");
            properties.put("spring.application.name", "test-service");
            try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.DEBUG);
                 AnnotationConfigApplicationContext context = context(
                         properties, ReadyAdapterConfiguration.class, SensitiveFindingConfiguration.class)) {
                MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
                context.publishEvent(readyEvent(context));
                await(() -> logs.events().stream().anyMatch(event -> event.getLevel() == Level.ERROR));

                assertEquals(ErrorCode.ADAPTER_FAILED.getCode(), bootstrap.failureCode());
                assertTrue(logs.events().stream().noneMatch(event ->
                        event.getFormattedMessage().contains("안전 진단 상세")));
            }
        }
    }

    @Test
    void limitsDetailedWarningGroupsAndCountsRepeatedDiagnostics() {
        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigApplicationContext context = context(
                     Map.of("mapinboot.web.enabled", "false", "spring.application.name", "test-service"),
                     ManyFailureCollectorConfiguration.class)) {
            context.publishEvent(readyEvent(context));
            await(() -> logs.events().stream().anyMatch(event ->
                    event.getFormattedMessage().contains("분석 완료")
                            || event.getLevel() == Level.ERROR));

            List<ILoggingEvent> warnings = logs.events().stream()
                    .filter(event -> event.getLevel() == Level.WARN)
                    .toList();
            assertEquals(6, warnings.size());
            assertEquals(5, warnings.stream()
                    .filter(event -> !event.getFormattedMessage().contains("추가 진단")).count());
            assertEquals(1, warnings.stream()
                    .filter(event -> event.getFormattedMessage().contains("추가 진단")).count());
            assertTrue(warnings.stream().anyMatch(event -> event.getFormattedMessage().contains("추가 진단")));
            assertTrue(warnings.stream().noneMatch(event -> event.getFormattedMessage().contains("\r")
                    || event.getFormattedMessage().contains("\nTOKEN")));
        }

        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigApplicationContext context = context(
                     Map.of("mapinboot.web.enabled", "false", "spring.application.name", "test-service"),
                     RepeatedDiagnosticCollectorConfiguration.class)) {
            context.publishEvent(readyEvent(context));
            await(() -> logs.events().stream().anyMatch(event ->
                    event.getFormattedMessage().contains("분석 완료")
                            || event.getLevel() == Level.ERROR));

            assertTrue(logs.events().stream().anyMatch(event -> event.getLevel() == Level.WARN
                    && event.getFormattedMessage().contains("100건")));
        }
    }

    @Test
    void includesSnapshotIssuesInTheRunWarningLimit() throws Exception {
        Path directory = tempDirectory.resolve("combined-warning-limit");
        Map<String, Object> properties = Map.of(
                "mapinboot.web.enabled", "false",
                "spring.application.name", "combined-warning-limit",
                "mapinboot.snapshot.directory", directory.toString());
        try (AnnotationConfigApplicationContext context = context(properties, ReadyAdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            context.publishEvent(readyEvent(context));
            await(() -> bootstrap.persistedSnapshot() != null || bootstrap.failureCode() != null);
            assertNull(bootstrap.failureCode());
        }

        Path validSnapshot;
        try (var files = Files.list(directory)) {
            validSnapshot = files.filter(path -> path.getFileName().toString().startsWith("snapshot-"))
                    .findFirst().orElseThrow();
        }
        Path corruptedSnapshot = directory.resolve(
                "snapshot-12345678-1234-1234-1234-123456789012.json");
        Files.copy(validSnapshot, corruptedSnapshot);
        Files.writeString(corruptedSnapshot, "{broken-json");

        try (CapturedSdkLogs logs = new CapturedSdkLogs(Level.INFO);
             AnnotationConfigApplicationContext context = context(
                     properties, ReadyAdapterConfiguration.class, ManyFailureCollectorConfiguration.class)) {
            context.publishEvent(readyEvent(context));
            await(() -> logs.events().stream().anyMatch(event ->
                    event.getFormattedMessage().contains("분석 완료")
                            || event.getLevel() == Level.ERROR));

            List<ILoggingEvent> warnings = logs.events().stream()
                    .filter(event -> event.getLevel() == Level.WARN)
                    .toList();
            assertEquals(6, warnings.size(), warnings.stream()
                    .map(ILoggingEvent::getFormattedMessage).toList().toString());
            assertEquals(5, warnings.stream()
                    .filter(event -> !event.getFormattedMessage().contains("추가 진단")).count());
            assertEquals(1, warnings.stream()
                    .filter(event -> event.getFormattedMessage().contains("추가 진단")).count());
            List<ILoggingEvent> snapshotWarnings = warnings.stream()
                    .filter(event -> event.getFormattedMessage().contains("snapshot-store"))
                    .toList();
            assertEquals(1, snapshotWarnings.size());
            assertTrue(snapshotWarnings.get(0).getFormattedMessage().contains("2건"),
                    snapshotWarnings.stream().map(ILoggingEvent::getFormattedMessage).toList().toString());
        }
    }

    @Test
    void bootstrapPersistsSnapshotAndRestoresItBeforeNextAnalysis() throws Exception {
        Path directory = tempDirectory.resolve("snapshots");
        String serviceName = "persisted-service";
        String snapshotId;

        try (AnnotationConfigApplicationContext first = context(Map.of(
                "spring.application.name", serviceName,
                "mapinboot.snapshot.directory", directory.toString()), ReadyAdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = first.getBean(MapInBootBootstrap.class);
            assertNotNull(first.getBean(LocalSnapshotStore.class));

            first.publishEvent(readyEvent(first));
            await(() -> bootstrap.persistedSnapshot() != null || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertNotNull(bootstrap.snapshot());
            assertNotNull(bootstrap.persistedSnapshot());
            snapshotId = bootstrap.persistedSnapshot().snapshotId();
            assertEquals(1, fileCount(directory));
        }

        try (AnnotationConfigApplicationContext second = context(Map.of(
                "spring.application.name", serviceName,
                "mapinboot.snapshot.directory", directory.toString()), ReadyAdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = second.getBean(MapInBootBootstrap.class);
            Instant restoredCapturedAt = second.getBean(LocalSnapshotStore.class)
                    .loadLatest(serviceName).orElseThrow().capturedAt();
            assertNull(bootstrap.persistedSnapshot());

            second.publishEvent(readyEvent(second));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);
            await(() -> bootstrap.failure() == null && bootstrap.snapshot() != null
                    && bootstrap.persistedSnapshot() != null
                    && bootstrap.persistedSnapshot().capturedAt().isAfter(restoredCapturedAt));

            assertNull(bootstrap.failure());
            assertEquals(snapshotId, bootstrap.persistedSnapshot().snapshotId());
            assertNotEquals(snapshotId, bootstrap.snapshot().snapshotId());
            assertEquals(bootstrap.persistedSnapshot().graphFingerprint(), bootstrap.snapshot().graphFingerprint());
        }
    }

    @Test
    void partialAnalysisKeepsPreviousPersistedSnapshot() throws Exception {
        Path directory = tempDirectory.resolve("partial-snapshots");
        String serviceName = "partial-service";
        String snapshotId;

        try (AnnotationConfigApplicationContext first = context(Map.of(
                "spring.application.name", serviceName,
                "mapinboot.snapshot.directory", directory.toString()), ReadyAdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = first.getBean(MapInBootBootstrap.class);
            first.publishEvent(readyEvent(first));
            await(() -> bootstrap.persistedSnapshot() != null || bootstrap.failure() != null);
            assertNull(bootstrap.failure());
            snapshotId = bootstrap.persistedSnapshot().snapshotId();
        }

        try (AnnotationConfigApplicationContext second = context(Map.of(
                "spring.application.name", serviceName,
                "mapinboot.snapshot.directory", directory.toString()), AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = second.getBean(MapInBootBootstrap.class);
            second.publishEvent(readyEvent(second));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertEquals(snapshotId, bootstrap.persistedSnapshot().snapshotId());
            assertEquals(1, fileCount(directory));
        }
    }

    @Test
    void firstPartialSnapshotIsNotPromotedToCompleteAfterRestart() throws Exception {
        Path directory = tempDirectory.resolve("first-partial-snapshots");
        String serviceName = "first-partial-service";

        try (AnnotationConfigApplicationContext first = context(Map.of(
                "spring.application.name", serviceName,
                "mapinboot.snapshot.directory", directory.toString()), AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = first.getBean(MapInBootBootstrap.class);
            first.publishEvent(readyEvent(first));
            await(() -> bootstrap.persistedSnapshot() != null || bootstrap.failure() != null);
            assertNull(bootstrap.failure());
            assertNotNull(bootstrap.persistedSnapshot());
            assertEquals(AnalysisStatus.PARTIAL,
                    bootstrap.persistedSnapshot().analysisStatus().get("analyzer"));
        }

        try (AnnotationConfigApplicationContext second = context(Map.of(
                "spring.application.name", serviceName,
                "mapinboot.snapshot.directory", directory.toString()), AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = second.getBean(MapInBootBootstrap.class);
            second.publishEvent(readyEvent(second));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertNotNull(bootstrap.persistedSnapshot());
            assertEquals(AnalysisStatus.PARTIAL,
                    bootstrap.persistedSnapshot().analysisStatus().get("analyzer"));
        }
    }

    @Test
    void readyAdaptersWithoutRequiredEndpointStructureAreNotPersistedAsComplete() {
        try (AnnotationConfigApplicationContext context = context(Map.of(
                "spring.application.name", "missing-structure-service"), MissingStructureConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            context.publishEvent(readyEvent(context));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);
            await(() -> "PARTIAL".equals(bootstrap.executionPhase()) || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertNotNull(bootstrap.collectionReport());
            assertEquals(AnalysisStatus.READY,
                    bootstrap.collectionReport().statusByAdapter().get("starter-endpoint-mapping"));
            assertNotNull(bootstrap.analysisReport());
            assertEquals(AnalysisStatus.READY,
                    bootstrap.analysisReport().statusByAdapter().get("analyzer"));
            assertNotNull(bootstrap.snapshot());
            assertNull(bootstrap.persistedSnapshot());
            assertEquals("PARTIAL", bootstrap.executionPhase());
        }
    }

    @Test
    void restoreRunsOnExecutorAndDoesNotBlockReadyEventThread() {
        AtomicReference<Runnable> task = new AtomicReference<>();
        Executor deferredExecutor = task::set;
        try (AnnotationConfigApplicationContext context = context(
                Map.of(), deferredExecutor, SlowSnapshotStoreConfiguration.class, AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            long start = System.nanoTime();

            context.publishEvent(readyEvent(context));

            long elapsedMillis = Duration.ofNanos(System.nanoTime() - start).toMillis();
            assertTrue(elapsedMillis < 500, "ApplicationReadyEvent 처리에서 복원 작업을 동기 실행하지 않아야 합니다.");
            assertNotNull(task.get());
            assertNull(bootstrap.collectionReport());
        }
    }

    @Test
    void snapshotWriteFailureKeepsCurrentAnalysisSeparateFromPersistedSnapshot() throws Exception {
        Path file = tempDirectory.resolve("snapshot-file");
        Files.writeString(file, "existing");

        try (AnnotationConfigApplicationContext context = context(Map.of(
                "spring.application.name", "write-failure-service",
                "mapinboot.snapshot.directory", file.toString()), ReadyAdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            context.publishEvent(readyEvent(context));
            await(() -> bootstrap.failure() instanceof MapInBootException exception
                    && exception.getErrorCode() == ErrorCode.SNAPSHOT_WRITE_FAILED);

            assertInstanceOf(MapInBootException.class, bootstrap.failure());
            assertEquals(ErrorCode.SNAPSHOT_WRITE_FAILED,
                    ((MapInBootException) bootstrap.failure()).getErrorCode());
            assertEquals("FAILED", bootstrap.executionPhase());
            assertEquals(ErrorCode.SNAPSHOT_WRITE_FAILED.getCode(), bootstrap.failureCode());
            assertNotNull(bootstrap.snapshot());
            assertNull(bootstrap.persistedSnapshot());
            assertEquals("existing", Files.readString(file));
        }
    }

    private AnnotationConfigApplicationContext context(Map<String, Object> properties, Class<?>... configurations) {
        return context(properties, true, configurations);
    }

    private AnnotationConfigApplicationContext contextWithoutTempDirectory(
            Map<String, Object> properties, Class<?>... configurations) {
        return context(properties, false, configurations);
    }

    private AnnotationConfigApplicationContext context(
            Map<String, Object> properties, boolean temporaryDirectory, Class<?>... configurations) {
        return context(properties, null, temporaryDirectory, configurations);
    }

    private AnnotationConfigApplicationContext context(
            Map<String, Object> properties, Executor executor, Class<?>... configurations) {
        return context(properties, executor, true, configurations);
    }

    private AnnotationConfigApplicationContext context(
            Map<String, Object> properties, Executor executor, boolean temporaryDirectory, Class<?>... configurations) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        Map<String, Object> contextProperties = new HashMap<>(properties);
        if (temporaryDirectory) {
            contextProperties.putIfAbsent("mapinboot.snapshot.directory",
                    tempDirectory.resolve("context-" + System.nanoTime()).toString());
        }
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", contextProperties));
        if (configurations.length > 0) {
            context.register(configurations);
        }
        if (executor != null) {
            context.registerBean("mapInBootExecutor", ExecutorService.class,
                    () -> new DelegatingExecutorService(executor));
        }
        context.register(MapInBootAutoConfiguration.class);
        context.refresh();
        return context;
    }

    private static final class DelegatingExecutorService extends java.util.concurrent.AbstractExecutorService {
        private final Executor delegate;

        private DelegatingExecutorService(Executor delegate) {
            this.delegate = delegate;
        }

        @Override
        public void shutdown() {
        }

        @Override
        public List<Runnable> shutdownNow() {
            return List.of();
        }

        @Override
        public boolean isShutdown() {
            return false;
        }

        @Override
        public boolean isTerminated() {
            return false;
        }

        @Override
        public boolean awaitTermination(long timeout, java.util.concurrent.TimeUnit unit) {
            return false;
        }

        @Override
        public void execute(Runnable command) {
            delegate.execute(command);
        }
    }

    private static final class CapturedSdkLogs implements AutoCloseable {
        private final Logger logger = (Logger) LoggerFactory.getLogger(MapInBootBootstrap.class);
        private final Level previousLevel = logger.getLevel();
        private final boolean previousAdditive = logger.isAdditive();
        private final ListAppender<ILoggingEvent> appender = new ListAppender<>();

        private CapturedSdkLogs(Level level) {
            appender.setContext(logger.getLoggerContext());
            appender.start();
            logger.addAppender(appender);
            logger.setLevel(level);
            logger.setAdditive(false);
        }

        private List<ILoggingEvent> events() {
            return List.copyOf(appender.list);
        }

        @Override
        public void close() {
            logger.detachAppender(appender);
            appender.stop();
            logger.setLevel(previousLevel);
            logger.setAdditive(previousAdditive);
        }
    }

    static class FailingCollector extends AbstractCollectorAdapter {
        FailingCollector(String id) {
            super(id, "로그 집계 오류 수집기", Set.of());
        }

        @Override
        public CollectionResult collect(CollectionContext context) {
            throw new IllegalStateException("COLLECTOR-EXCEPTION-CANARY");
        }
    }

    private long fileCount(Path directory) throws java.io.IOException {
        try (java.util.stream.Stream<Path> paths = Files.list(directory)) {
            return paths.filter(path -> path.getFileName().toString()
                    .matches("snapshot-[0-9a-fA-F-]{36}\\.json")).count();
        }
    }

    private void assertInvalidProperties(Map<String, Object> properties) {
        Exception exception = org.junit.jupiter.api.Assertions.assertThrows(Exception.class, () -> context(properties));
        assertTrue(hasCause(exception, MapInBootException.class));
    }

    private void assertServiceId(Map<String, Object> properties, String expectedServiceId) {
        try (AnnotationConfigApplicationContext context = context(properties, AdapterConfiguration.class)) {
            MapInBootBootstrap bootstrap = context.getBean(MapInBootBootstrap.class);
            TestCollector collector = context.getBean(TestCollector.class);
            TestAnalyzer analyzer = context.getBean(TestAnalyzer.class);

            context.publishEvent(readyEvent(context));
            await(() -> bootstrap.snapshot() != null || bootstrap.failure() != null);

            assertNull(bootstrap.failure());
            assertEquals(expectedServiceId, collector.serviceId());
            assertEquals(expectedServiceId, analyzer.serviceId());
        }
    }

    private boolean hasCause(Throwable throwable, Class<? extends Throwable> type) {
        Throwable current = throwable;
        while (current != null) {
            if (type.isInstance(current)) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private ApplicationReadyEvent readyEvent(AnnotationConfigApplicationContext context) {
        SpringApplication application = new SpringApplication(TestApplication.class);
        application.setMainApplicationClass(TestApplication.class);
        return readyEvent(context, application);
    }

    private ApplicationReadyEvent readyEvent(AnnotationConfigApplicationContext context, SpringApplication application) {
        return new ApplicationReadyEvent(application, new String[0], context, Duration.ZERO);
    }

    private void await(Check check) {
        long deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
        while (!check.done() && System.nanoTime() < deadline) {
            Thread.onSpinWait();
        }
        assertTrue(check.done(), "비동기 분석 결과가 제한 시간 안에 생성되어야 합니다.");
    }

    @FunctionalInterface
    private interface Check {
        boolean done();
    }

    @Configuration(proxyBeanMethods = false)
    static class AdapterConfiguration {
        @Bean
        TestCollector testCollector() {
            return new TestCollector();
        }

        @Bean
        TestAnalyzer testAnalyzer() {
            return new TestAnalyzer();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class ReadyAdapterConfiguration {
        @Bean
        ReadyCollector readyCollector() {
            return new ReadyCollector();
        }

        @Bean
        ReadyAnalyzer readyAnalyzer() {
            return new ReadyAnalyzer();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class StatefulEnabledCollectorConfiguration {
        @Bean
        StatefulEnabledCollector statefulEnabledCollector() {
            return new StatefulEnabledCollector();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class ManyFailureCollectorConfiguration {
        @Bean
        FailingCollector collectorOne() {
            return new FailingCollector("bad\r\nTOKEN");
        }

        @Bean
        FailingCollector collectorTwo() {
            return new FailingCollector("collector-two");
        }

        @Bean
        FailingCollector collectorThree() {
            return new FailingCollector("collector-three");
        }

        @Bean
        FailingCollector collectorFour() {
            return new FailingCollector("collector-four");
        }

        @Bean
        FailingCollector collectorFive() {
            return new FailingCollector("collector-five");
        }

        @Bean
        FailingCollector collectorSix() {
            return new FailingCollector("collector-six");
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class RepeatedDiagnosticCollectorConfiguration {
        @Bean
        AbstractCollectorAdapter repeatedDiagnosticCollector() {
            return new AbstractCollectorAdapter("repeated", "반복 진단 수집기", Set.of()) {
                @Override
                public CollectionResult collect(CollectionContext context) {
                    List<AdapterDiagnostic> diagnostics = java.util.stream.IntStream.range(0, 100)
                            .mapToObj(ignored -> new AdapterDiagnostic(
                                    id(), ErrorCode.INVALID_STATE, "반복 진단"))
                            .toList();
                    return new CollectionResult(id(), List.of(), List.of(), AnalysisStatus.PARTIAL, diagnostics);
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class BlockingAnalysisConfiguration {
        @Bean
        BlockingCollector blockingCollector() {
            return new BlockingCollector();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class HostExecutorConfiguration {
        @Bean(destroyMethod = "")
        ExecutorService hostExecutor() {
            return Executors.newSingleThreadExecutor();
        }
    }

    static class BlockingCollector extends AbstractCollectorAdapter {
        private final CountDownLatch started = new CountDownLatch(1);
        private final CountDownLatch release = new CountDownLatch(1);
        private final CountDownLatch interrupted = new CountDownLatch(1);
        private volatile Thread runningThread;
        private volatile boolean interruptPreserved;

        BlockingCollector() {
            super("blocking-collector", "종료 동기화 확인용 수집기", Set.of());
        }

        @Override
        public CollectionResult collect(CollectionContext context) {
            runningThread = Thread.currentThread();
            Thread.currentThread().setContextClassLoader(
                    new ClassLoader(Thread.currentThread().getContextClassLoader()) { });
            started.countDown();
            try {
                release.await();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                interruptPreserved = Thread.currentThread().isInterrupted();
                interrupted.countDown();
            }
            return new CollectionResult(id(), List.of(), List.of(), AnalysisStatus.READY, List.of());
        }

        boolean interruptPreserved() {
            return interruptPreserved;
        }

        void interruptWorker() {
            runningThread.interrupt();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class NonCooperativeCollectorConfiguration {
        @Bean
        NonCooperativeCollector nonCooperativeCollector() {
            return new NonCooperativeCollector();
        }

        @Bean
        ReadyAnalyzer readyAnalyzer() {
            return new ReadyAnalyzer();
        }
    }

    static class NonCooperativeCollector extends AbstractCollectorAdapter {
        private final CountDownLatch started = new CountDownLatch(1);
        private final CountDownLatch interrupted = new CountDownLatch(1);
        private final CountDownLatch release = new CountDownLatch(1);

        NonCooperativeCollector() {
            super("non-cooperative-collector", "종료 인터럽트 무시 검증용 수집기", Set.of());
        }

        @Override
        public CollectionResult collect(CollectionContext context) {
            started.countDown();
            while (release.getCount() > 0) {
                try {
                    release.await();
                } catch (InterruptedException exception) {
                    interrupted.countDown();
                }
            }
            return new CollectionResult(id(), List.of(), List.of(), AnalysisStatus.READY, List.of());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class MissingStructureConfiguration {
        @Bean
        MissingStructureCollector missingStructureCollector() {
            return new MissingStructureCollector();
        }

        @Bean
        EmptyReadyAnalyzer emptyReadyAnalyzer() {
            return new EmptyReadyAnalyzer();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class FailingProviderConfiguration {
        @Bean
        CollectionProvider collectionProvider() {
            return new CollectionProvider() {
                @Override
                public com.mapinboot.core.collection.model.CollectionReport execute(
                        CollectionContext context,
                        java.util.Collection<com.mapinboot.core.collection.CollectorAdapter> adapters
                ) {
                    throw new MapInBootException(ErrorCode.INVALID_STATE, "Provider failure");
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class FailingFindingConfiguration {
        @Bean
        FindingEvaluator findingEvaluator() {
            return ignored -> {
                throw new IllegalStateException("Finding evaluation failure");
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class SensitiveFindingConfiguration {
        @Bean
        FindingEvaluator findingEvaluator() {
            return ignored -> {
                IllegalStateException failure = new IllegalStateException(
                        "MESSAGE-CANARY password=PASSWORD-CANARY token=TOKEN-CANARY");
                failure.initCause(new IllegalArgumentException(
                        "CAUSE-CANARY SELECT-CANARY session=SESSION-CANARY path=PATH-CANARY"));
                failure.addSuppressed(new IllegalStateException(
                        "SUPPRESSED-CANARY token=TOKEN-CANARY session=SESSION-CANARY"));
                throw failure;
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class ManyCoverageFindingConfiguration {
        @Bean
        FindingEvaluator findingEvaluator() {
            List<AdapterDiagnostic> diagnostics = List.of(
                    "CHAIN_MISSING", "CHAIN_ORDER", "PUBLIC_ENDPOINT", "METHOD_MISMATCH",
                    "FILTER_ORDER", "OBJECT_BINDING", "STATE_BYPASS").stream()
                    .map(ruleId -> new AdapterDiagnostic(
                            "finding-coverage:" + ruleId, ErrorCode.INVALID_STATE, "COVERAGE-SUMMARY-CANARY"))
                    .toList();
            return new FindingEvaluator() {
                @Override
                public List<Finding> evaluate(com.mapinboot.core.analysis.model.AnalysisReport report) {
                    return List.of();
                }

                @Override
                public FindingEvaluation evaluateWithDiagnostics(
                        com.mapinboot.core.analysis.model.AnalysisReport report) {
                    return new FindingEvaluation(List.of(), diagnostics);
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class DiagnosticFindingConfiguration {
        @Bean
        FindingEvaluator findingEvaluator() {
            return new FindingEvaluator() {
                @Override
                public List<Finding> evaluate(com.mapinboot.core.analysis.model.AnalysisReport report) {
                    return List.of();
                }

                @Override
                public FindingEvaluation evaluateWithDiagnostics(
                        com.mapinboot.core.analysis.model.AnalysisReport report) {
                    Finding finding = new Finding("test-finding", "TEST_RULE", "테스트 Finding", "확인된 결과",
                            Confidence.LIKELY, List.of(), List.of(), List.of(), "근거 확인");
                    return new FindingEvaluation(List.of(finding), List.of(
                            new AdapterDiagnostic("finding-rule:TEST_RULE", ErrorCode.ADAPTER_FAILED,
                                    "규칙 진단")));
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class BuildPropertiesConfiguration {
        @Bean
        BuildProperties buildProperties() {
            java.util.Properties properties = new java.util.Properties();
            properties.setProperty("version", "build-version");
            return new BuildProperties(properties);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class SlowSnapshotStoreConfiguration {
        @Bean
        LocalSnapshotStore localSnapshotStore() {
            return new SlowSnapshotStore();
        }
    }

    static class SlowSnapshotStore extends LocalSnapshotStore {
        SlowSnapshotStore() {
            super(Path.of("slow-snapshot-store"), 7, new com.mapinboot.starter.snapshot.SnapshotJsonCodec());
        }

        @Override
        public java.util.Optional<com.mapinboot.core.snapshot.Snapshot> loadLatest(String serviceId) {
            try {
                Thread.sleep(750);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
            return java.util.Optional.empty();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class PausingCodecConfiguration {
        @Bean
        @Primary
        PausingSnapshotJsonCodec pausingSnapshotJsonCodec() {
            return new PausingSnapshotJsonCodec();
        }
    }

    static class PausingSnapshotJsonCodec extends SnapshotJsonCodec {
        private final CountDownLatch entered = new CountDownLatch(1);
        private final CountDownLatch interrupted = new CountDownLatch(1);
        private final CountDownLatch release = new CountDownLatch(1);

        @Override
        public String encode(com.mapinboot.core.snapshot.Snapshot snapshot) {
            entered.countDown();
            boolean wasInterrupted = false;
            while (true) {
                try {
                    release.await();
                    break;
                } catch (InterruptedException exception) {
                    wasInterrupted = true;
                    interrupted.countDown();
                }
            }
            if (wasInterrupted) Thread.currentThread().interrupt();
            return super.encode(snapshot);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class BlockingSaveConfiguration {
        @Bean
        BlockingSaveSnapshotStore blockingSaveSnapshotStore(
                MapInBootProperties properties, SnapshotJsonCodec codec) {
            return new BlockingSaveSnapshotStore(
                    Path.of(properties.getSnapshot().getDirectory()), properties.getSnapshot().getRetentionDays(), codec);
        }
    }

    static class BlockingSaveSnapshotStore extends LocalSnapshotStore {
        private final CountDownLatch saveStarted = new CountDownLatch(1);
        private final CountDownLatch interrupted = new CountDownLatch(1);
        private final CountDownLatch release = new CountDownLatch(1);
        private final CountDownLatch saveCompleted = new CountDownLatch(1);

        BlockingSaveSnapshotStore(Path directory, int retentionDays, SnapshotJsonCodec codec) {
            super(directory, retentionDays, codec);
        }

        @Override
        public java.util.Optional<com.mapinboot.core.snapshot.Snapshot> save(
                com.mapinboot.core.snapshot.Snapshot snapshot, boolean complete) {
            saveStarted.countDown();
            boolean wasInterrupted = false;
            while (true) {
                try {
                    release.await();
                    break;
                } catch (InterruptedException exception) {
                    wasInterrupted = true;
                    interrupted.countDown();
                }
            }
            try {
                if (wasInterrupted) Thread.currentThread().interrupt();
                return super.save(snapshot, complete);
            } finally {
                saveCompleted.countDown();
            }
        }
    }

    static class TestCollector extends AbstractCollectorAdapter {
        private final AtomicInteger calls = new AtomicInteger();
        private final AtomicReference<String> serviceId = new AtomicReference<>();

        TestCollector() {
            super("collector", "테스트 수집기", Set.of("ENDPOINT_MAPPING"));
        }

        @Override
        public CollectionResult collect(CollectionContext context) {
            calls.incrementAndGet();
            serviceId.set(context.serviceId());
            Evidence evidence = new Evidence("evidence", EvidenceSource.RUNTIME, "endpoint", "테스트 근거");
            String path = context.applicationContext().getEnvironment()
                    .getProperty("mapinboot.test.endpoint-path", "/test");
            Fact fact = new Fact(
                    "fact", "ENDPOINT_MAPPING", "endpoint",
                    Map.of("httpMethod", "GET", "path", path, "handler", "TestHandler#handle"),
                    List.of("evidence"));
            AdapterDiagnostic diagnostic = new AdapterDiagnostic("collector", ErrorCode.INVALID_STATE, "부분 확인");
            return new CollectionResult(id(), List.of(fact), List.of(evidence), AnalysisStatus.READY, List.of(diagnostic));
        }

        int calls() {
            return calls.get();
        }

        String serviceId() {
            return serviceId.get();
        }
    }

    static class ReadyCollector extends TestCollector {
        @Override
        public CollectionResult collect(CollectionContext context) {
            CollectionResult result = super.collect(context);
            return new CollectionResult(result.adapterId(), result.facts(), result.evidence(), AnalysisStatus.READY,
                    result.diagnostics());
        }
    }

    static class StatefulEnabledCollector extends TestCollector {
        private final AtomicInteger enabledCalls = new AtomicInteger();

        @Override
        public boolean enabled() {
            return enabledCalls.getAndIncrement() == 0;
        }

        int enabledCalls() {
            return enabledCalls.get();
        }
    }

    static class MissingStructureCollector extends AbstractCollectorAdapter {
        MissingStructureCollector() {
            super("starter-endpoint-mapping", "필수 Endpoint 구조 없는 테스트 수집기", Set.of("ENDPOINT_MAPPING"));
        }

        @Override
        public CollectionResult collect(CollectionContext context) {
            return new CollectionResult(id(), List.of(), List.of(), AnalysisStatus.READY, List.of());
        }
    }

    static class TestAnalyzer extends AbstractAnalysisAdapter {
        private final AtomicInteger calls = new AtomicInteger();
        private final AtomicReference<String> serviceId = new AtomicReference<>();

        TestAnalyzer() {
            super("analyzer", "테스트 분석기", Set.of(EdgeType.FLOWS_TO.name()));
        }

        @Override
        public Set<String> requiredFactTypes() {
            return Set.of("ENDPOINT_MAPPING");
        }

        @Override
        public AnalysisResult analyze(AnalysisContext context) {
            calls.incrementAndGet();
            serviceId.set(context.serviceId());
            Relation relation = new Relation(
                    "relation", "endpoint", "TestHandler#handle", EdgeType.FLOWS_TO,
                    Map.of("flowKind", "HANDLER"), Confidence.CONFIRMED, List.of("evidence"));
            return new AnalysisResult(id(), List.of(relation), List.of(), AnalysisStatus.PARTIAL, List.of());
        }

        int calls() {
            return calls.get();
        }

        String serviceId() {
            return serviceId.get();
        }
    }

    static class ReadyAnalyzer extends TestAnalyzer {
        @Override
        public AnalysisResult analyze(AnalysisContext context) {
            AnalysisResult result = super.analyze(context);
            return new AnalysisResult(result.adapterId(), result.relations(), result.additionalEvidence(), AnalysisStatus.READY,
                    result.diagnostics());
        }
    }

    static class EmptyReadyAnalyzer extends AbstractAnalysisAdapter {
        EmptyReadyAnalyzer() {
            super("analyzer", "빈 구조 테스트 분석기", Set.of());
        }

        @Override
        public AnalysisResult analyze(AnalysisContext context) {
            return new AnalysisResult(id(), List.of(), List.of(), AnalysisStatus.READY, List.of());
        }
    }

    static class TestApplication {
    }
}
