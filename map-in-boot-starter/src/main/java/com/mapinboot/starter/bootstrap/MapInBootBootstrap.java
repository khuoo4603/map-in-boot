package com.mapinboot.starter.bootstrap;

import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.AnalysisAdapter;
import com.mapinboot.core.analysis.AnalysisProvider;
import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.collection.CollectionProvider;
import com.mapinboot.core.collection.CollectorAdapter;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.FindingEvaluationException;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.SafeStackTraceFormatter;
import com.mapinboot.core.common.SdkLoggingPolicy;
import com.mapinboot.core.snapshot.Snapshot;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureAssembler;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureCollector;
import com.mapinboot.starter.snapshot.LocalSnapshotStore;
import com.mapinboot.starter.snapshot.SnapshotAssembler;
import com.mapinboot.starter.snapshot.SnapshotJsonCodec;
import com.mapinboot.starter.web.MapInBootWebPaths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.core.env.Environment;
import org.springframework.web.context.WebApplicationContext;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.info.BuildProperties;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationListener;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.context.event.EventListener;

// 기동 완료 이후 Core 실행 조정 및 결과 보존
public class MapInBootBootstrap implements ApplicationListener<ApplicationReadyEvent> {
    private static final Log log = LogFactory.getLog(MapInBootBootstrap.class);

    private final ApplicationContext applicationContext;
    private final CollectionProvider collectionProvider;
    private final AnalysisProvider analysisProvider;
    private final List<CollectorAdapter> collectorAdapters;
    private final List<AnalysisAdapter> analysisAdapters;
    private final Executor executor;
    private final SnapshotAssembler snapshotAssembler;
    private final SnapshotJsonCodec snapshotJsonCodec;
    private final LocalSnapshotStore snapshotStore;
    private final RuntimeArchitectureAssembler runtimeArchitectureAssembler;
    private final List<RuntimeArchitectureCollector> runtimeArchitectureCollectors;
    private final String instanceId = UUID.randomUUID().toString();
    private final Object stateLock = new Object();
    private final AtomicBoolean started = new AtomicBoolean();
    private final AtomicBoolean contextClosing = new AtomicBoolean();
    private final AtomicReference<CollectionReport> collectionReport = new AtomicReference<>();
    private final AtomicReference<AnalysisReport> analysisReport = new AtomicReference<>();
    private final AtomicReference<Snapshot> snapshot = new AtomicReference<>();
    private final AtomicReference<Snapshot> persistedSnapshot = new AtomicReference<>();
    private final AtomicReference<ErrorCode> failureCode = new AtomicReference<>();
    private final AtomicReference<List<AdapterDiagnostic>> findingDiagnostics = new AtomicReference<>(List.of());
    private final AtomicReference<List<AdapterDiagnostic>> snapshotDiagnostics = new AtomicReference<>(List.of());
    private final AtomicBoolean currentExecutionComplete = new AtomicBoolean();
    private final AtomicBoolean persistenceComplete = new AtomicBoolean();
    private final AtomicBoolean persistenceSkipped = new AtomicBoolean();
    private final AtomicBoolean interruptionRecorded = new AtomicBoolean();
    private long analysisStartedAtNanos;

    public MapInBootBootstrap(
            ApplicationContext applicationContext,
            CollectionProvider collectionProvider,
            AnalysisProvider analysisProvider,
            List<CollectorAdapter> collectorAdapters,
            List<AnalysisAdapter> analysisAdapters,
            Executor executor,
            SnapshotAssembler snapshotAssembler,
            SnapshotJsonCodec snapshotJsonCodec,
            LocalSnapshotStore snapshotStore,
            RuntimeArchitectureAssembler runtimeArchitectureAssembler,
            List<RuntimeArchitectureCollector> runtimeArchitectureCollectors
    ) {
        this.applicationContext = applicationContext;
        this.collectionProvider = collectionProvider;
        this.analysisProvider = analysisProvider;
        this.collectorAdapters = List.copyOf(collectorAdapters);
        this.analysisAdapters = List.copyOf(analysisAdapters);
        this.executor = executor;
        this.snapshotAssembler = snapshotAssembler;
        this.snapshotJsonCodec = snapshotJsonCodec;
        this.snapshotStore = snapshotStore;
        this.runtimeArchitectureAssembler = runtimeArchitectureAssembler;
        this.runtimeArchitectureCollectors = List.copyOf(runtimeArchitectureCollectors);
    }

    // ApplicationReady 이후 단일 비동기 실행 위임
    @Override
    public void onApplicationEvent(ApplicationReadyEvent event) {
        if (event.getApplicationContext() != applicationContext) {
            return;
        }
        // 종료와 기동 완료 수락을 같은 잠금에서 직렬화해 종료 후 작업 접수 차단
        synchronized (stateLock) {
            if (contextClosing.get() || !started.compareAndSet(false, true)) {
                return;
            }
            analysisStartedAtNanos = System.nanoTime();
        }
        log.info("[Map in Boot] 애플리케이션 구조 분석을 시작합니다.");
        String serviceId = serviceId(event);
        if (serviceId == null) {
            MapInBootException exception = new MapInBootException(
                    ErrorCode.INVALID_CONFIG,
                    "Map in Boot 서비스 식별자를 확인할 수 없습니다.");
            if (publishIfOpen(() -> setFailure(exception))) {
                logTerminalFailure("기동", exception);
            }
            return;
        }
        try {
            executor.execute(() -> analyze(serviceId));
        } catch (RuntimeException exception) {
            if (publishIfOpen(() -> setFailure(exception))) {
                logTerminalFailure("작업 등록", exception);
            }
        }
    }

    // 종료 Context의 지연 작업 결과 게시 차단
    @EventListener
    public void onContextClosed(ContextClosedEvent event) {
        if (event.getApplicationContext() == applicationContext) {
            synchronized (stateLock) {
                contextClosing.set(true);
            }
        }
    }

    // 수집 및 분석 결과 보존
    private void analyze(String serviceId) {
        Thread thread = Thread.currentThread();
        ClassLoader originalClassLoader = thread.getContextClassLoader();
        try {
            analyzeInContext(serviceId);
        } finally {
            if (thread.getContextClassLoader() != originalClassLoader) {
                try {
                    thread.setContextClassLoader(originalClassLoader);
                } catch (SecurityException exception) {
                    log.warn("[Map in Boot] 분석 작업 Thread Context ClassLoader 복원 실패"
                            + " | 영향: 실행기 스레드가 기존 ClassLoader 상태를 유지할 수 있음"
                            + " | 조치: Host 보안 정책을 확인하세요.");
                }
            }
        }
    }

    private void analyzeInContext(String serviceId) {
        long totalStartedAt = System.nanoTime();
        long restoreNanos = 0;
        long collectionNanos = 0;
        long analysisNanos = 0;
        long runtimeArchitectureNanos = 0;
        long assemblyNanos = 0;
        long validationEncodeNanos = 0;
        long persistenceNanos = 0;
        List<SafeDiagnostic> recoverableDiagnostics = new java.util.ArrayList<>();
        List<AdapterDiagnostic> coverageDiagnostics = List.of();
        if (!publishIfOpen(() -> {
            findingDiagnostics.set(List.of());
            snapshotDiagnostics.set(List.of());
        })) {
            return;
        }
        try {
            // 직전 보존본 조회는 현재 수집·분석 실행과 별도 상태로 유지
            long stageStartedAt = System.nanoTime();
            try {
                restorePersistedSnapshot(serviceId, recoverableDiagnostics);
            } finally {
                restoreNanos = System.nanoTime() - stageStartedAt;
            }
            if (shouldStop()) {
                return;
            }
            CollectionReport collected;
            stageStartedAt = System.nanoTime();
            try {
                collected = collectionProvider.execute(
                        new CollectionContext(applicationContext, serviceId, instanceId), collectorAdapters);
            } finally {
                collectionNanos = System.nanoTime() - stageStartedAt;
            }
            if (shouldStop()) {
                return;
            }
            if (!publishIfOpen(() -> collectionReport.set(collected))) {
                return;
            }
            addDiagnostics(recoverableDiagnostics, "Collector", collected.diagnostics());
            addIncompleteStatuses(recoverableDiagnostics, "Collector", collected.statusByAdapter());
            AnalysisReport analyzed;
            stageStartedAt = System.nanoTime();
            try {
                analyzed = analysisProvider.execute(new AnalysisContext(collected, serviceId), analysisAdapters);
            } finally {
                analysisNanos = System.nanoTime() - stageStartedAt;
            }
            if (shouldStop()) {
                return;
            }
            if (!publishIfOpen(() -> analysisReport.set(analyzed))) {
                return;
            }
            addDiagnostics(recoverableDiagnostics, "Analyzer", analyzed.diagnostics());
            addIncompleteStatuses(recoverableDiagnostics, "Analyzer", analyzed.statusByAdapter());
            stageStartedAt = System.nanoTime();
            RuntimeArchitecture runtimeArchitecture;
            try {
                runtimeArchitecture = runtimeArchitectureAssembler.assemble(
                        serviceId, collected, runtimeArchitectureCollectors);
            } finally {
                runtimeArchitectureNanos = System.nanoTime() - stageStartedAt;
            }
            if (shouldStop()) {
                return;
            }
            stageStartedAt = System.nanoTime();
            SnapshotAssembler.SnapshotAssemblyResult assembly;
            try {
                assembly = snapshotAssembler.assembleWithDiagnostics(
                        analyzed, serviceId, instanceId, applicationVersion(), runtimeArchitecture);
            } finally {
                assemblyNanos = System.nanoTime() - stageStartedAt;
            }
            Snapshot assembled = assembly.snapshot();
            coverageDiagnostics = assembly.findingDiagnostics().stream()
                    .filter(this::isCoverageDiagnostic)
                    .toList();
            addDiagnostics(recoverableDiagnostics, "Finding Rule", assembly.findingDiagnostics().stream()
                    .filter(diagnostic -> !isCoverageDiagnostic(diagnostic))
                    .toList());
            if (shouldStop()) {
                return;
            }
            boolean structureComplete = hasRequiredStructure(collected);
            boolean complete = isComplete(collected, analyzed) && assembly.findingDiagnostics().isEmpty()
                    && !assembled.nodes().isEmpty();
            stageStartedAt = System.nanoTime();
            try {
                snapshotJsonCodec.encode(assembled);
            } finally {
                validationEncodeNanos = System.nanoTime() - stageStartedAt;
            }
            if (shouldStop()) {
                return;
            }
            if (!publishIfOpen(() -> {
                findingDiagnostics.set(assembly.findingDiagnostics());
                currentExecutionComplete.set(complete);
                snapshot.set(assembled);
            })) {
                return;
            }
            Optional<Snapshot> persisted = Optional.empty();
            if (snapshotStore != null) {
                if (shouldStop()) {
                    return;
                }
                stageStartedAt = System.nanoTime();
                try {
                    // 필수 Fact 구조 미충족·READY 상태 Snapshot의 완료 오인 방지
                    if (structureComplete || hasIncompleteStatus(collected.statusByAdapter())
                            || hasIncompleteStatus(analyzed.statusByAdapter())) {
                        persisted = snapshotStore.saveWithDiagnostics(
                                assembled, complete,
                                (code, count) -> addDiagnostic(
                                        recoverableDiagnostics, "SnapshotSave", "snapshot-store", code, count));
                    }
                } finally {
                    persistenceNanos = System.nanoTime() - stageStartedAt;
                }
            }
            Optional<Snapshot> saved = persisted;
            if (!publishIfOpen(() -> {
                persistenceSkipped.set(snapshotStore != null && saved.isEmpty());
                saved.ifPresent(persistedSnapshot::set);
                snapshotDiagnostics.set(groupSnapshotDiagnostics(recoverableDiagnostics));
                persistenceComplete.set(true);
            })) {
                return;
            }
            if (shouldStop()) {
                return;
            }
            logRecoverableDiagnostics(recoverableDiagnostics, coverageDiagnostics);
            logCompletion(assembled, complete && !persistenceSkipped.get());
            logWebAccessPath();
        } catch (RuntimeException exception) {
            if (!publishIfOpen(() -> {
                if (exception instanceof FindingEvaluationException findingEvaluationException) {
                    findingDiagnostics.set(findingEvaluationException.diagnostics());
                    addDiagnostics(recoverableDiagnostics, "Finding Rule", findingEvaluationException.diagnostics());
                }
                snapshotDiagnostics.set(groupSnapshotDiagnostics(recoverableDiagnostics));
                setFailure(exception);
            })) {
                return;
            }
            if (shouldStop()) {
                return;
            }
            logRecoverableDiagnostics(recoverableDiagnostics, coverageDiagnostics);
            logTerminalFailure("분석", exception);
        } finally {
            logStageTiming(restoreNanos, collectionNanos, analysisNanos, runtimeArchitectureNanos,
                    assemblyNanos, validationEncodeNanos, persistenceNanos,
                    System.nanoTime() - totalStartedAt);
        }
    }

    private void logStageTiming(
            long restoreNanos,
            long collectionNanos,
            long analysisNanos,
            long runtimeArchitectureNanos,
            long assemblyNanos,
            long validationEncodeNanos,
            long persistenceNanos,
            long totalNanos) {
        if (!SdkLoggingPolicy.isDetailedDebugEnabled(applicationContext.getEnvironment())
                || !log.isDebugEnabled()) {
            return;
        }
        log.debug("[Map in Boot] 실행 단계 시간(ms) | restore=" + millis(restoreNanos)
                + " | collection=" + millis(collectionNanos)
                + " | analysis=" + millis(analysisNanos)
                + " | runtimeArchitecture=" + millis(runtimeArchitectureNanos)
                + " | snapshotAssembly=" + millis(assemblyNanos)
                + " | validationEncode=" + millis(validationEncodeNanos)
                + " | persistence=" + millis(persistenceNanos)
                + " | total=" + millis(totalNanos)
                + " | 중첩: snapshotAssembly 내부 Graph·Fingerprint·Finding 시간 별도 로그");
    }

    private long millis(long nanos) {
        return Math.max(0L, nanos) / 1_000_000;
    }

    private boolean publishIfOpen(Runnable publication) {
        boolean logInterruption;
        synchronized (stateLock) {
            if (contextClosing.get()) {
                return false;
            }
            if (Thread.currentThread().isInterrupted()) {
                if (!persistenceComplete.get()) {
                    failureCode.compareAndSet(null, ErrorCode.ADAPTER_FAILED);
                    logInterruption = interruptionRecorded.compareAndSet(false, true);
                } else {
                    logInterruption = false;
                }
            } else {
                publication.run();
                return true;
            }
        }
        if (logInterruption) {
            logInterruptedExecution();
        }
        return false;
    }

    private boolean shouldStop() {
        if (contextClosing.get()) {
            return true;
        }
        if (persistenceComplete.get()) {
            return false;
        }
        if (!Thread.currentThread().isInterrupted()) {
            return false;
        }
        boolean recordInterruption = false;
        synchronized (stateLock) {
            if (!contextClosing.get() && !persistenceComplete.get()) {
                failureCode.compareAndSet(null, ErrorCode.ADAPTER_FAILED);
                recordInterruption = interruptionRecorded.compareAndSet(false, true);
            }
        }
        if (recordInterruption) {
            logInterruptedExecution();
        }
        return true;
    }

    private void logInterruptedExecution() {
        log.warn("[Map in Boot] 분석 작업 중단 | 오류 " + ErrorCode.ADAPTER_FAILED.getCode()
                + " | 결과: 현재 실행을 완료하지 못했습니다 | 조치: 작업 실행기와 종료 상태를 확인하세요.");
    }

    private void setFailure(RuntimeException exception) {
        ErrorCode code = exception instanceof MapInBootException mapInBootException
                ? mapInBootException.getErrorCode() : ErrorCode.ADAPTER_FAILED;
        synchronized (stateLock) {
            if (!persistenceComplete.get()) {
                failureCode.set(code == null ? ErrorCode.ADAPTER_FAILED : code);
            }
        }
    }

    private void logTerminalFailure(String phase, RuntimeException exception) {
        ErrorCode code = exception instanceof MapInBootException mapInBootException
                ? mapInBootException.getErrorCode() : ErrorCode.ADAPTER_FAILED;
        String errorCode = code == null ? ErrorCode.ADAPTER_FAILED.getCode() : code.getCode();
        log.error("[Map in Boot] 분석 실패 | 단계 " + phase + " | 오류 " + errorCode
                + " | 결과: 현재 분석을 완료하지 못했습니다 | 조치: SDK 진단과 설정을 확인하세요.");
        logSafeTrace(exception);
    }

    private void logRecoverableDiagnostics(
            List<SafeDiagnostic> diagnostics, List<AdapterDiagnostic> coverageDiagnostics) {
        List<SafeDiagnostic> allDiagnostics = new ArrayList<>(diagnostics);
        if (!coverageDiagnostics.isEmpty()) {
            List<String> rules = coverageDiagnostics.stream()
                    .filter(this::isCoverageDiagnostic)
                    .map(AdapterDiagnostic::adapterId)
                    .map(id -> id.substring("finding-coverage:".length()))
                    .map(this::safeIdentifier)
                    .distinct()
                    .limit(7)
                    .toList();
            allDiagnostics.add(0, new SafeDiagnostic("Finding Rule", "finding-coverage:" + String.join(",", rules),
                    ErrorCode.INVALID_STATE, causeCategory(ErrorCode.INVALID_STATE), rules.size()));
        }
        Map<String, SafeDiagnostic> groups = new LinkedHashMap<>();
        for (SafeDiagnostic diagnostic : allDiagnostics) {
            String phaseKey = "snapshot-store".equals(diagnostic.target()) ? "" : diagnostic.phase();
            String key = phaseKey + "|" + diagnostic.target() + "|" + diagnostic.errorCode().getCode();
            groups.merge(key, diagnostic, (first, next) -> first.withCount(first.count() + next.count()));
        }
        int emitted = 0;
        int overflowGroups = 0;
        int overflowItems = 0;
        for (SafeDiagnostic diagnostic : groups.values()) {
            if (emitted == 5) {
                overflowGroups++;
                overflowItems += diagnostic.count();
                continue;
            }
            if (diagnostic.target().startsWith("finding-coverage:")) {
                log.warn("[Map in Boot] Finding Rule 평가 범위 불완전 | Rule "
                        + diagnostic.target().substring("finding-coverage:".length())
                        + " | 영향: 일부 보안 결론 미평가 | 조치: 수집 범위와 진단을 확인하세요.");
            } else {
                log.warn("[Map in Boot] " + diagnostic.phase() + " 부분 실패 | 대상 " + diagnostic.target()
                        + " | 오류 " + diagnostic.errorCode().getCode() + " (" + diagnostic.causeCategory() + ")"
                        + (diagnostic.count() > 1 ? " | " + diagnostic.count() + "건" : "")
                        + " | 영향: 해당 범위 미확인 | 조치: 상태와 설정을 점검하세요.");
            }
            emitted++;
        }
        if (overflowGroups > 0) {
            log.warn("[Map in Boot] 추가 진단 " + overflowGroups + "개 그룹, " + overflowItems
                    + "건을 요약했습니다.");
        }
    }

    private List<AdapterDiagnostic> groupSnapshotDiagnostics(List<SafeDiagnostic> diagnostics) {
        Map<String, SafeDiagnostic> groups = new LinkedHashMap<>();
        for (SafeDiagnostic diagnostic : diagnostics) {
            if (!"snapshot-store".equals(diagnostic.target())) {
                continue;
            }
            groups.merge(diagnostic.errorCode().getCode(), diagnostic,
                    (first, next) -> first.withCount(first.count() + next.count()));
        }
        return groups.values().stream()
                .map(diagnostic -> new AdapterDiagnostic(
                        diagnostic.target(), diagnostic.errorCode(),
                        diagnostic.errorCode().getDescription()
                                + (diagnostic.count() > 1 ? " (" + diagnostic.count() + "건)" : "")))
                .toList();
    }

    private void addDiagnostics(List<SafeDiagnostic> target, String phase, List<AdapterDiagnostic> diagnostics) {
        for (AdapterDiagnostic diagnostic : diagnostics) {
            if (diagnostic == null || isCoverageDiagnostic(diagnostic)) {
                continue;
            }
            addDiagnostic(target, phase, diagnostic.adapterId(), diagnostic.errorCode(), 1);
        }
    }

    private void addIncompleteStatuses(
            List<SafeDiagnostic> target, String phase, Map<String, AnalysisStatus> statuses) {
        Set<String> diagnosedTargets = target.stream()
                .filter(diagnostic -> diagnostic.phase().equals(safeIdentifier(phase)))
                .map(diagnostic -> diagnostic.target())
                .collect(java.util.stream.Collectors.toSet());
        for (Map.Entry<String, AnalysisStatus> entry : statuses.entrySet()) {
            String safeTarget = safeIdentifier(entry.getKey());
            if ((entry.getValue() == AnalysisStatus.PARTIAL || entry.getValue() == AnalysisStatus.UNKNOWN)
                    && !diagnosedTargets.contains(safeTarget)) {
                ErrorCode code = entry.getValue() == AnalysisStatus.UNKNOWN
                        ? ErrorCode.ADAPTER_FAILED : ErrorCode.INVALID_STATE;
                addDiagnostic(target, phase, safeTarget, code, 1);
            }
        }
    }

    private void addDiagnostic(
            List<SafeDiagnostic> target, String phase, String adapterId, ErrorCode code, int count) {
        String safePhase = safeIdentifier(phase);
        String safeTarget = safeIdentifier(adapterId);
        ErrorCode safeCode = code == null ? ErrorCode.ADAPTER_FAILED : code;
        target.add(new SafeDiagnostic(safePhase, safeTarget, safeCode,
                causeCategory(safeCode), count));
    }

    private boolean isCoverageDiagnostic(AdapterDiagnostic diagnostic) {
        return diagnostic != null && diagnostic.adapterId() != null
                && diagnostic.adapterId().startsWith("finding-coverage:");
    }

    private String causeCategory(ErrorCode code) {
        return switch (code) {
            case INVALID_CONFIG -> "설정 또는 의존성 오류";
            case INVALID_STATE -> "범위 또는 근거 불충분";
            case SNAPSHOT_READ_FAILED -> "저장본 읽기 오류";
            case SNAPSHOT_WRITE_FAILED -> "저장 오류";
            case ADAPTER_FAILED -> "구성요소 실행 오류";
            default -> "SDK 처리 오류";
        };
    }

    private String safeIdentifier(String value) {
        if (value == null || value.isBlank()) {
            return "미확인";
        }
        String safe = value.replaceAll("[^A-Za-z0-9_.:-]", "_");
        return safe.length() <= 64 ? safe : safe.substring(0, 64);
    }

    private void logCompletion(Snapshot snapshot, boolean complete) {
        double elapsedSeconds = Math.max(0L, System.nanoTime() - analysisStartedAtNanos) / 1_000_000_000.0;
        String elapsed = String.format(Locale.ROOT, "%.2f초", elapsedSeconds);
        log.info("[Map in Boot] 분석 완료 | " + (complete ? "READY" : "PARTIAL")
                + " | Node " + snapshot.nodes().size() + "개 | Edge " + snapshot.edges().size()
                + "개 | Finding " + snapshot.findings().size() + "건 | " + elapsed);
    }

    private void logWebAccessPath() {
        if (!(applicationContext instanceof WebApplicationContext webApplicationContext)) {
            return;
        }
        Environment environment = applicationContext.getEnvironment();
        if (!environment.getProperty("mapinboot.web.enabled", Boolean.class, true)) {
            return;
        }
        jakarta.servlet.ServletContext servletContext = webApplicationContext.getServletContext();
        String configuredContextPath = environment.getProperty("server.servlet.context-path", "");
        String resolvedContextPath = servletContext == null ? null : servletContext.getContextPath();
        if (resolvedContextPath == null || resolvedContextPath.isBlank()) {
            resolvedContextPath = configuredContextPath;
        }
        String contextPath = safePath(resolvedContextPath);
        String servletPath = safePath(environment.getProperty("spring.mvc.servlet.path", ""));
        if (contextPath == null || servletPath == null) {
            return;
        }
        log.info("[Map in Boot] 분석 결과 조회: " + contextPath + servletPath + MapInBootWebPaths.BASE + "/");
    }

    private String safePath(String value) {
        String path = value == null ? "" : value.trim();
        if (path.isEmpty() || "/".equals(path)) {
            return "";
        }
        if (path.length() > 120 || !path.matches("/?[A-Za-z0-9._~/-]+/?") || path.contains("..")) {
            return null;
        }
        if (!path.startsWith("/")) {
            path = "/" + path;
        }
        while (path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        return path;
    }

    private void logSafeTrace(RuntimeException exception) {
        Environment environment = applicationContext.getEnvironment();
        if (!SdkLoggingPolicy.isDetailedDebugEnabled(environment)
                || !log.isDebugEnabled()) {
            return;
        }
        log.debug(SafeStackTraceFormatter.format("실행", exception));
    }

    private String serviceId(ApplicationReadyEvent event) {
        String configuredName = applicationContext.getEnvironment().getProperty("spring.application.name");
        if (configuredName != null && !configuredName.isBlank()) {
            return configuredName;
        }
        Class<?> mainApplicationClass = event.getSpringApplication().getMainApplicationClass();
        if (mainApplicationClass == null || !event.getSpringApplication().getAllSources().contains(mainApplicationClass)) {
            return null;
        }
        return mainApplicationClass.getName();
    }

    private String applicationVersion() {
        String configuredVersion = applicationContext.getEnvironment().getProperty("spring.application.version");
        if (configuredVersion != null && !configuredVersion.isBlank()) {
            return configuredVersion;
        }
        for (BuildProperties buildProperties : applicationContext.getBeansOfType(BuildProperties.class).values()) {
            if (buildProperties.getVersion() != null && !buildProperties.getVersion().isBlank()) {
                return buildProperties.getVersion();
            }
        }
        return "UNKNOWN";
    }

    private void restorePersistedSnapshot(String serviceId, List<SafeDiagnostic> diagnostics) {
        if (snapshotStore == null) {
            return;
        }
        try {
            snapshotStore.loadLatestWithDiagnostics(serviceId, (code, count) -> addDiagnostic(
                    diagnostics, "SnapshotRestore", "snapshot-store", code, count))
                    .ifPresent(snapshot -> publishIfOpen(() -> persistedSnapshot.set(snapshot)));
        } catch (RuntimeException exception) {
            ErrorCode code = exception instanceof MapInBootException mapInBootException
                    ? mapInBootException.getErrorCode() : ErrorCode.SNAPSHOT_READ_FAILED;
            addDiagnostic(diagnostics, "Snapshot 복원", "snapshot-store", code, 1);
        }
    }

    // PARTIAL·UNKNOWN 상태 포함 여부 확인
    private boolean hasIncompleteStatus(Map<String, AnalysisStatus> statuses) {
        return statuses.containsValue(AnalysisStatus.PARTIAL) || statuses.containsValue(AnalysisStatus.UNKNOWN);
    }

    private boolean isComplete(CollectionReport collection, AnalysisReport analysis) {
        // 활성 Adapter 전체 READY와 필수 구조 Fact 존재를 Snapshot 재사용·보존 판단에 적용
        if (collection == null || analysis == null) {
            return false;
        }
        Set<String> activeCollectorIds = new java.util.HashSet<>(collection.statusByAdapter().keySet());
        Set<String> activeAnalyzerIds = new java.util.HashSet<>(analysis.statusByAdapter().keySet());
        if (activeCollectorIds.isEmpty()) {
            return false;
        }
        if (!allReady(activeCollectorIds, collection.statusByAdapter())) {
            return false;
        }
        if (!activeAnalyzerIds.isEmpty()
                && !allReady(activeAnalyzerIds, analysis.statusByAdapter())) {
            return false;
        }
        if (activeAnalyzerIds.isEmpty() && !analysis.statusByAdapter().isEmpty()) {
            return false;
        }
        return hasRequiredStructure(collection)
                && !hasIncompleteStatus(collection.statusByAdapter())
                && !hasIncompleteStatus(analysis.statusByAdapter());
    }

    // Snapshot 완료 판정에 필요한 Fact 유형 포함 여부 확인
    private boolean hasRequiredStructure(CollectionReport collection) {
        if (collection == null) {
            return false;
        }
        Set<String> activeCollectorIds = new java.util.HashSet<>(collection.statusByAdapter().keySet());
        Set<String> requiredFactTypes = requiredStructureTypes(activeCollectorIds);
        if (requiredFactTypes == null) {
            return false;
        }
        Set<String> collectedFactTypes = collection.facts().stream()
                .map(com.mapinboot.core.evidence.Fact::type)
                .collect(java.util.stream.Collectors.toSet());
        return collectedFactTypes.containsAll(requiredFactTypes);
    }

    private boolean allReady(Set<String> activeIds, java.util.Map<String, AnalysisStatus> statuses) {
        return !statuses.isEmpty()
                && statuses.size() == activeIds.size()
                && statuses.keySet().containsAll(activeIds)
                && statuses.values().stream().allMatch(AnalysisStatus.READY::equals);
    }

    private Set<String> requiredStructureTypes(Set<String> activeCollectorIds) {
        Set<String> required = new java.util.HashSet<>();
        try {
            for (CollectorAdapter adapter : collectorAdapters) {
                if (!activeCollectorIds.contains(adapter.id())) {
                    continue;
                }
                Set<String> supportedTypes = adapter.getSupportedTypes();
                if (supportedTypes == null) {
                    return null;
                }
                for (String type : Set.of(MapInBootConstants.FactType.ENDPOINT_MAPPING, MapInBootConstants.FactType.SERVLET_REGISTRATION, MapInBootConstants.FactType.SECURITY_CHAIN)) {
                    if (supportedTypes.contains(type)) {
                        required.add(type);
                    }
                }
            }
            return required;
        } catch (RuntimeException exception) {
            return null;
        }
    }

    public CollectionReport collectionReport() {
        return collectionReport.get();
    }

    public AnalysisReport analysisReport() {
        return analysisReport.get();
    }

    public Snapshot snapshot() {
        return snapshot.get();
    }

    public Snapshot persistedSnapshot() {
        return persistedSnapshot.get();
    }

    public String executionPhase() {
        return statusView().executionPhase();
    }

    /** 상태 API가 한 번의 실행 상태 publication을 읽기 위한 일관된 조회 값 */
    public StatusView statusView() {
        synchronized (stateLock) {
            CollectionReport collected = collectionReport.get();
            AnalysisReport analyzed = analysisReport.get();
            Snapshot current = snapshot.get();
            Snapshot persisted = persistedSnapshot.get();
            ErrorCode error = failureCode.get();
            String phase = executionPhase(collected, analyzed, current, error,
                    currentExecutionComplete.get(), persistenceComplete.get(), persistenceSkipped.get());
            return new StatusView(phase, collected, analyzed, current, persisted,
                    findingDiagnostics.get(), snapshotDiagnostics.get(),
                    error == null ? null : error.getCode());
        }
    }

    private String executionPhase(
            CollectionReport collected,
            AnalysisReport analyzed,
            Snapshot current,
            ErrorCode error,
            boolean executionComplete,
            boolean persisted,
            boolean saveSkipped) {
        if (error != null) {
            return "FAILED";
        }
        if (collected == null) {
            return started.get() ? "RUNNING" : "NOT_STARTED";
        }
        if (analyzed == null) {
            return "COLLECTING";
        }
        if (current == null) {
            return "ANALYZING";
        }
        if (!persisted) {
            return "ANALYZING";
        }
        if (hasIncompleteStatus(collected.statusByAdapter()) || hasIncompleteStatus(analyzed.statusByAdapter())) {
            return "PARTIAL";
        }
        if (!executionComplete || saveSkipped) {
            return "PARTIAL";
        }
        return "COMPLETED";
    }

    public String failureCode() {
        ErrorCode currentFailureCode = failureCode.get();
        return currentFailureCode == null ? null : currentFailureCode.getCode();
    }

    public List<AdapterDiagnostic> findingDiagnostics() {
        return findingDiagnostics.get();
    }

    /** 현재 실행의 Snapshot 저장소 진단 목록 */
    public List<AdapterDiagnostic> snapshotDiagnostics() {
        return snapshotDiagnostics.get();
    }

    Throwable failure() {
        ErrorCode currentFailureCode = failureCode.get();
        return currentFailureCode == null ? null
                : new MapInBootException(currentFailureCode, "Map in Boot 분석 실패");
    }

    private record SafeDiagnostic(
            String phase, String target, ErrorCode errorCode, String causeCategory, int count) {
        private SafeDiagnostic withCount(int updatedCount) {
            return new SafeDiagnostic(phase, target, errorCode, causeCategory, updatedCount);
        }
    }

    public record StatusView(
            String executionPhase,
            CollectionReport collectionReport,
            AnalysisReport analysisReport,
            Snapshot snapshot,
            Snapshot persistedSnapshot,
            List<AdapterDiagnostic> findingDiagnostics,
            List<AdapterDiagnostic> snapshotDiagnostics,
            String failureCode) {
        public StatusView {
            findingDiagnostics = List.copyOf(findingDiagnostics);
            snapshotDiagnostics = List.copyOf(snapshotDiagnostics);
        }
    }
}
