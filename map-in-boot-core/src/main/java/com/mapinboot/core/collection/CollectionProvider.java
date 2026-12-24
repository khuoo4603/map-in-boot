package com.mapinboot.core.collection;

import com.mapinboot.core.analysis.bytecode.ClassBytecodeScanner;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.SafeStackTraceFormatter;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

// 의존성 순서에 따라 수집을 실행하고 실패 상태를 Collector 단위로 격리 집계
public class CollectionProvider {
    private static final Log log = LogFactory.getLog(CollectionProvider.class);
    private final boolean detailedDebugEnabled;

    public CollectionProvider() {
        this(false);
    }

    public CollectionProvider(boolean detailedDebugEnabled) {
        this.detailedDebugEnabled = detailedDebugEnabled;
    }

    // 활성 상태와 선행 완료 여부를 확인하며 Fact·Evidence·진단을 누적
    public CollectionReport execute(CollectionContext context, Collection<CollectorAdapter> adapters) {
        if (context == null || adapters == null) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Collection 실행 입력이 올바르지 않습니다.");
        }
        return ClassBytecodeScanner.withExecutionScope(() -> executeInScope(context, adapters));
    }

    private CollectionReport executeInScope(CollectionContext context, Collection<CollectorAdapter> adapters) {
        // 한 Provider 실행 안에서는 공유하고 다음 실행과는 분리하는 컨텍스트 정체성
        CollectionContext executionContext = new CollectionContext(
                context.applicationContext(), context.serviceId(), context.instanceId());

        // Adapter ID 중복 검증 및 등록 순서 보존
        Map<String, CollectorAdapter> registered = register(adapters);
        Map<String, AnalysisStatus> statusByAdapter = new LinkedHashMap<>();
        List<Fact> facts = new ArrayList<>();
        List<Evidence> evidence = new ArrayList<>();
        Map<String, Fact> factsById = new LinkedHashMap<>();
        Map<String, Evidence> evidenceById = new LinkedHashMap<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        List<CollectorAdapter> pending = new ArrayList<>();
        Set<String> activeIds = new LinkedHashSet<>();

        // 비활성 Adapter 제외 및 활성 의존성 대상 확정
        for (Map.Entry<String, CollectorAdapter> entry : registered.entrySet()) {
            try {
                if (entry.getValue().enabled()) {
                    pending.add(entry.getValue());
                    activeIds.add(entry.getKey());
                }
            } catch (Exception exception) {
                logSafeTrace("Collector 활성 상태 확인", exception);
                fail(entry.getKey(), ErrorCode.ADAPTER_FAILED, "활성 상태 확인 실패", statusByAdapter, diagnostics);
            }
        }

        // 선행 Collector 완료 상태 기반 실행 순서 결정
        while (!pending.isEmpty()) {
            boolean executed = false;
            Iterator<CollectorAdapter> iterator = pending.iterator();

            while (iterator.hasNext()) {
                CollectorAdapter adapter = iterator.next();
                String adapterId = adapter.id();
                boolean waiting = false;
                boolean invalid = false;
                Set<String> dependencies;
                try {
                    dependencies = adapter.dependsOn();
                } catch (Exception exception) {
                    logSafeTrace("Collector 의존성 확인", exception);
                    dependencies = null;
                }
                if (dependencies == null) {
                    invalid = true;
                } else {
                    for (String dependencyId : dependencies) {
                        if (dependencyId == null || dependencyId.isBlank()
                                || adapterId.equals(dependencyId)
                                || !registered.containsKey(dependencyId)
                                || !activeIds.contains(dependencyId)) {
                            invalid = true;
                            break;
                        }
                        AnalysisStatus dependencyStatus = statusByAdapter.get(dependencyId);
                        if (dependencyStatus == null) {
                            waiting = true;
                        } else if (dependencyStatus != AnalysisStatus.READY) {
                            invalid = true;
                            break;
                        }
                    }
                }
                // 아직 완료되지 않은 선행 의존성 대기
                if (waiting && !invalid) {
                    continue;
                }
                iterator.remove();
                executed = true;

                // 실패·비활성·누락 선행 의존성의 UNKNOWN 전환
                if (invalid) {
                    fail(adapterId, ErrorCode.INVALID_CONFIG, "선행 Collector 의존성 미충족", statusByAdapter, diagnostics);
                    continue;
                }
                collect(executionContext, adapter, adapterId, facts, evidence, factsById, evidenceById,
                        statusByAdapter, diagnostics);
            }

            if (executed) {
                continue;
            }
            // 진행 불가 잔여 Adapter의 순환 의존성 처리
            for (CollectorAdapter adapter : pending) {
                fail(adapter.id(), ErrorCode.INVALID_CONFIG, "순환 Collector 의존성", statusByAdapter, diagnostics);
            }
            pending.clear();
        }

        return new CollectionReport(facts, evidence, statusByAdapter, diagnostics);
    }

    // Adapter ID 기반 등록 및 공개 계약 검증
    private Map<String, CollectorAdapter> register(Collection<CollectorAdapter> adapters) {
        Map<String, CollectorAdapter> registered = new LinkedHashMap<>();

        for (CollectorAdapter adapter : adapters) {
            if (adapter == null) {
                throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Collector 등록 정보가 올바르지 않습니다.");
            }
            String adapterId = adapter.id();
            if (adapterId == null || adapterId.isBlank()) {
                throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Collector ID가 올바르지 않습니다.");
            }
            if (registered.putIfAbsent(adapterId, adapter) != null) {
                throw new MapInBootException(ErrorCode.DUPLICATE_ADAPTER, "Collector ID가 중복되었습니다.");
            }
        }
        return registered;
    }

    // 개별 Collector 실패 격리 및 정상 결과 집계
    private void collect(
            CollectionContext context,
            CollectorAdapter adapter,
            String adapterId,
            List<Fact> facts,
            List<Evidence> evidence,
            Map<String, Fact> factsById,
            Map<String, Evidence> evidenceById,
            Map<String, AnalysisStatus> statusByAdapter,
            List<AdapterDiagnostic> diagnostics
    ) {
        try {
            CollectionResult result = adapter.collect(context);
            if (result == null || !Objects.equals(adapterId, result.adapterId()) || result.status() == null) {
                fail(adapterId, ErrorCode.ADAPTER_FAILED, "Collector 결과가 올바르지 않습니다.", statusByAdapter, diagnostics);
                return;
            }
            // Fact·Evidence ID 충돌에 따른 READY 상태 하향 기준
            Set<String> conflictingEvidenceIds = conflictingEvidenceIds(evidenceById, result.evidence());
            boolean hasConflict = addFacts(
                    adapterId, facts, factsById, result.facts(), diagnostics,
                    new LinkedHashSet<>(), conflictingEvidenceIds);
            hasConflict |= addEvidence(adapterId, evidence, evidenceById, result.evidence(),
                    diagnostics, new LinkedHashSet<>());
            diagnostics.addAll(result.diagnostics());
            statusByAdapter.put(adapterId, conflictedStatus(result.status(), hasConflict));
        } catch (Exception exception) {
            logSafeTrace("Collector 실행", exception);
            fail(adapterId, ErrorCode.ADAPTER_FAILED, "Collector 실행 실패", statusByAdapter, diagnostics);
        }
    }

    private void logSafeTrace(String phase, Exception exception) {
        if (!detailedDebugEnabled || !log.isDebugEnabled()) {
            return;
        }
        log.debug(SafeStackTraceFormatter.format(phase, exception));
    }

    // 실패 Adapter의 UNKNOWN 상태 및 Diagnostic 기록
    private void fail(
            String adapterId,
            ErrorCode errorCode,
            String summary,
            Map<String, AnalysisStatus> statusByAdapter,
            List<AdapterDiagnostic> diagnostics
    ) {
        statusByAdapter.put(adapterId, AnalysisStatus.UNKNOWN);
        diagnostics.add(new AdapterDiagnostic(adapterId, errorCode, "Adapter [" + adapterId + "] " + summary));
    }

    // 충돌 발생 READY 결과의 PARTIAL 하향
    private AnalysisStatus conflictedStatus(AnalysisStatus status, boolean hasConflict) {
        return hasConflict && status == AnalysisStatus.READY ? AnalysisStatus.PARTIAL : status;
    }

    // 동일 Fact 제외 및 상이한 동일 ID 충돌 격리
    private boolean addFacts(
            String adapterId,
            List<Fact> target,
            Map<String, Fact> factsById,
            List<Fact> values,
            List<AdapterDiagnostic> diagnostics,
            Set<String> conflictIds,
            Set<String> conflictingEvidenceIds
    ) {
        boolean hasConflict = false;
        for (Fact value : values) {
            Fact existing = factsById.get(value.id());
            if (value.equals(existing)) {
                continue;
            }
            List<String> invalidEvidenceIds = value.evidenceIds().stream()
                    .filter(conflictingEvidenceIds::contains)
                    .toList();
            if (!invalidEvidenceIds.isEmpty()) {
                hasConflict = true;
                diagnostics.add(new AdapterDiagnostic(
                        adapterId, ErrorCode.INVALID_STATE,
                        "Adapter [" + adapterId + "] Fact [" + value.id()
                                + "] 제외: 충돌 Evidence 참조 " + invalidEvidenceIds));
                continue;
            }
            if (existing != null) {
                hasConflict = true;
                if (conflictIds.add(value.id())) {
                    diagnostics.add(new AdapterDiagnostic(
                            adapterId, ErrorCode.INVALID_STATE,
                            "Adapter [" + adapterId + "] Fact ID 충돌: " + value.id()));
                }
                continue;
            }
            target.add(value);
            factsById.put(value.id(), value);
        }
        return hasConflict;
    }

    // 기존 또는 동일 결과 내에서 서로 다른 내용으로 중복된 Evidence ID 추출
    private Set<String> conflictingEvidenceIds(Map<String, Evidence> existingById, List<Evidence> values) {
        Map<String, Evidence> knownById = new LinkedHashMap<>(existingById);
        Set<String> conflictingIds = new LinkedHashSet<>();
        for (Evidence value : values) {
            Evidence existing = knownById.putIfAbsent(value.id(), value);
            if (existing != null && !existing.equals(value)) {
                conflictingIds.add(value.id());
            }
        }
        return conflictingIds;
    }

    // 동일 Evidence 제외 및 상이한 동일 ID 충돌 격리
    private boolean addEvidence(
            String adapterId,
            List<Evidence> target,
            Map<String, Evidence> evidenceById,
            List<Evidence> values,
            List<AdapterDiagnostic> diagnostics,
            Set<String> conflictIds
    ) {
        boolean hasConflict = false;
        for (Evidence value : values) {
            Evidence existing = evidenceById.get(value.id());
            if (value.equals(existing)) {
                continue;
            }
            if (existing != null) {
                hasConflict = true;
                if (conflictIds.add(value.id())) {
                    diagnostics.add(new AdapterDiagnostic(
                            adapterId, ErrorCode.INVALID_STATE,
                            "Adapter [" + adapterId + "] Evidence ID 충돌: " + value.id()));
                }
                continue;
            }
            target.add(value);
            evidenceById.put(value.id(), value);
        }
        return hasConflict;
    }
}
