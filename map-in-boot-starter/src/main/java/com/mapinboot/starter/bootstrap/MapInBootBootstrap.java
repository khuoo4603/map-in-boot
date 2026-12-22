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
import com.mapinboot.core.snapshot.Snapshot;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureAssembler;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureCollector;
import com.mapinboot.starter.snapshot.LocalSnapshotStore;
import com.mapinboot.starter.snapshot.SnapshotAssembler;
import com.mapinboot.starter.snapshot.SnapshotJsonCodec;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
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
    private final AtomicBoolean started = new AtomicBoolean();
    private final AtomicBoolean contextClosing = new AtomicBoolean();
    private final AtomicReference<CollectionReport> collectionReport = new AtomicReference<>();
    private final AtomicReference<AnalysisReport> analysisReport = new AtomicReference<>();
    private final AtomicReference<Snapshot> snapshot = new AtomicReference<>();
    private final AtomicReference<Snapshot> persistedSnapshot = new AtomicReference<>();
    private final AtomicReference<Throwable> failure = new AtomicReference<>();
    private final AtomicReference<List<AdapterDiagnostic>> findingDiagnostics = new AtomicReference<>(List.of());
    private final AtomicBoolean currentExecutionComplete = new AtomicBoolean();
    private final AtomicBoolean persistenceComplete = new AtomicBoolean();
    private final AtomicBoolean persistenceSkipped = new AtomicBoolean();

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
        // 이 ApplicationContext의 기동 완료만 한 번 수락해 분석을 중복 실행하지 않음
        if (event.getApplicationContext() != applicationContext || contextClosing.get()) {
            return;
        }
        if (!started.compareAndSet(false, true)) {
            return;
        }
        String serviceId = serviceId(event);
        if (serviceId == null) {
            MapInBootException exception = new MapInBootException(
                    ErrorCode.INVALID_CONFIG,
                    "Map in Boot 서비스 식별자를 확인할 수 없습니다.");
            failure.set(exception);
            log.error(failureSummary(exception));
            return;
        }
        try {
            executor.execute(() -> analyze(serviceId));
        } catch (RuntimeException exception) {
            if (!contextClosing.get()) {
                failure.set(exception);
                log.error(failureSummary(exception));
            }
        }
    }

    // 종료 Context의 지연 작업 결과 게시 차단
    @EventListener
    public void onContextClosed(ContextClosedEvent event) {
        if (event.getApplicationContext() == applicationContext) {
            contextClosing.set(true);
        }
    }

    // 수집 및 분석 결과 보존
    private void analyze(String serviceId) {
        try {
            findingDiagnostics.set(List.of());
            // 직전 보존본 조회는 현재 수집·분석 실행과 별도 상태로 유지
            restorePersistedSnapshot(serviceId);
            if (shouldStop()) {
                return;
            }
            CollectionReport collected = collectionProvider.execute(
                    new CollectionContext(applicationContext, serviceId, instanceId), collectorAdapters);
            if (shouldStop()) {
                return;
            }
            collectionReport.set(collected);
            AnalysisReport analyzed = analysisProvider.execute(new AnalysisContext(collected, serviceId), analysisAdapters);
            if (shouldStop()) {
                return;
            }
            analysisReport.set(analyzed);
            var runtimeArchitecture = runtimeArchitectureAssembler.assemble(
                    serviceId, collected, runtimeArchitectureCollectors);
            if (shouldStop()) {
                return;
            }
            SnapshotAssembler.SnapshotAssemblyResult assembly = snapshotAssembler.assembleWithDiagnostics(
                    analyzed, serviceId, instanceId, applicationVersion(), runtimeArchitecture);
            Snapshot assembled = assembly.snapshot();
            findingDiagnostics.set(assembly.findingDiagnostics());
            if (Thread.currentThread().isInterrupted()) {
                return;
            }
            boolean complete = isComplete(collected, analyzed) && assembly.findingDiagnostics().isEmpty();
            currentExecutionComplete.set(complete);
            snapshotJsonCodec.encode(assembled);
            if (shouldStop()) {
                return;
            }
            snapshot.set(assembled);
            if (snapshotStore != null) {
                if (shouldStop()) {
                    return;
                }
                Optional<Snapshot> persisted = snapshotStore.save(
                        assembled, complete);
                persistenceSkipped.set(persisted.isEmpty());
                persisted.ifPresent(persistedSnapshot::set);
            }
            persistenceComplete.set(true);

            if (collectorAdapters.isEmpty() || analysisAdapters.isEmpty()) {
                log.warn("Map in Boot 분석에 필요한 Adapter가 등록되지 않았습니다.");
                return;
            }
            if (hasIncompleteStatus(collected.statusByAdapter()) || hasIncompleteStatus(analyzed.statusByAdapter())) {
                log.warn("Map in Boot 분석이 부분 상태로 완료되었습니다.");
                return;
            }
            if (!assembly.findingDiagnostics().isEmpty()) {
                log.warn("Map in Boot Finding Rule 평가가 부분 상태로 완료되었습니다.");
                return;
            }
            log.info("Map in Boot 분석이 완료되었습니다.");
        } catch (RuntimeException exception) {
            if (contextClosing.get()) {
                return;
            }
            if (exception instanceof FindingEvaluationException findingEvaluationException) {
                findingDiagnostics.set(findingEvaluationException.diagnostics());
            }
            failure.set(exception);
            log.error(failureSummary(exception));
        }
    }

    private boolean shouldStop() {
        return contextClosing.get() || Thread.currentThread().isInterrupted();
    }

    private String failureSummary(RuntimeException exception) {
        if (exception instanceof MapInBootException mapInBootException) {
            return "Map in Boot 분석 실행 실패: " + mapInBootException.getErrorCode().getCode();
        }
        return "Map in Boot 분석 실행 중 예상하지 못한 오류가 발생했습니다.";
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

    private void restorePersistedSnapshot(String serviceId) {
        if (snapshotStore == null) {
            return;
        }
        try {
            snapshotStore.loadLatest(serviceId).ifPresent(persistedSnapshot::set);
        } catch (RuntimeException exception) {
            failure.set(exception);
            log.error(failureSummary(exception));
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
        Set<String> activeCollectorIds = activeIds(collectorAdapters);
        Set<String> activeAnalyzerIds = activeIds(analysisAdapters);
        if (activeCollectorIds == null || activeAnalyzerIds == null
                || activeCollectorIds.isEmpty()) {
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
        Set<String> requiredFactTypes = requiredStructureTypes(activeCollectorIds);
        if (requiredFactTypes == null) {
            return false;
        }
        Set<String> collectedFactTypes = collection.facts().stream()
                .map(com.mapinboot.core.evidence.Fact::type)
                .collect(java.util.stream.Collectors.toSet());
        return collectedFactTypes.containsAll(requiredFactTypes)
                && !hasIncompleteStatus(collection.statusByAdapter())
                && !hasIncompleteStatus(analysis.statusByAdapter());
    }

    private Set<String> activeIds(List<?> adapters) {
        Set<String> ids = new java.util.HashSet<>();
        try {
            for (Object adapter : adapters) {
                boolean enabled;
                String id;
                if (adapter instanceof CollectorAdapter collectorAdapter) {
                    enabled = collectorAdapter.enabled();
                    id = collectorAdapter.id();
                } else if (adapter instanceof AnalysisAdapter analysisAdapter) {
                    enabled = analysisAdapter.enabled();
                    id = analysisAdapter.id();
                } else {
                    return null;
                }
                if (enabled) {
                    if (id == null || id.isBlank() || !ids.add(id)) {
                        return null;
                    }
                }
            }
            return ids;
        } catch (RuntimeException exception) {
            return null;
        }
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
        if (failure.get() != null) {
            return "FAILED";
        }
        CollectionReport collected = collectionReport.get();
        AnalysisReport analyzed = analysisReport.get();
        if (collected == null) {
            return started.get() ? "RUNNING" : "NOT_STARTED";
        }
        if (analyzed == null) {
            return "COLLECTING";
        }
        if (snapshot.get() == null) {
            return "ANALYZING";
        }
        if (!persistenceComplete.get()) {
            return "ANALYZING";
        }
        if (hasIncompleteStatus(collected.statusByAdapter()) || hasIncompleteStatus(analyzed.statusByAdapter())) {
            return "PARTIAL";
        }
        if (!currentExecutionComplete.get() || persistenceSkipped.get()) {
            return "PARTIAL";
        }
        return "COMPLETED";
    }

    public String failureCode() {
        Throwable currentFailure = failure.get();
        if (currentFailure == null) {
            return null;
        }
        if (currentFailure instanceof MapInBootException exception && exception.getErrorCode() != null) {
            return exception.getErrorCode().getCode();
        }
        return ErrorCode.ADAPTER_FAILED.getCode();
    }

    public List<AdapterDiagnostic> findingDiagnostics() {
        return findingDiagnostics.get();
    }

    Throwable failure() {
        return failure.get();
    }
}
