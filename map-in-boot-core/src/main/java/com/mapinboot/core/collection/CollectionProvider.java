package com.mapinboot.core.collection;

import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.MapInBootException;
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

    // 활성 상태와 선행 완료 여부를 확인하며 Fact·Evidence·진단을 누적
    public CollectionReport execute(CollectionContext context, Collection<CollectorAdapter> adapters) {
        if (context == null || adapters == null) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Collection 실행 입력이 올바르지 않습니다.");
        }

        // Adapter ID 중복 검증 및 등록 순서 보존
        Map<String, CollectorAdapter> registered = register(adapters);
        Map<String, AnalysisStatus> statusByAdapter = new LinkedHashMap<>();
        List<Fact> facts = new ArrayList<>();
        List<Evidence> evidence = new ArrayList<>();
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
                collect(context, adapter, adapterId, facts, evidence, statusByAdapter, diagnostics);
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
            Set<String> conflictingEvidenceIds = conflictingEvidenceIds(evidence, result.evidence());
            boolean hasConflict = addFacts(
                    adapterId, facts, result.facts(), diagnostics, new LinkedHashSet<>(), conflictingEvidenceIds);
            hasConflict |= addEvidence(adapterId, evidence, result.evidence(), diagnostics, new LinkedHashSet<>());
            diagnostics.addAll(result.diagnostics());
            statusByAdapter.put(adapterId, conflictedStatus(result.status(), hasConflict));
        } catch (Exception exception) {
            logSafeTrace("Collector 실행", exception);
            fail(adapterId, ErrorCode.ADAPTER_FAILED, "Collector 실행 실패", statusByAdapter, diagnostics);
        }
    }

    private void logSafeTrace(String phase, Exception exception) {
        if (!log.isDebugEnabled()) {
            return;
        }
        StringBuilder trace = new StringBuilder("[Map in Boot] ").append(phase).append(" 안전 진단 상세 | 원인 ")
                .append(exception.getClass().getSimpleName());
        StackTraceElement[] frames = exception.getStackTrace();
        int frameCount = Math.min(frames.length, 20);
        for (int index = 0; index < frameCount; index++) {
            StackTraceElement frame = frames[index];
            trace.append("\n  at ").append(frame.getClassName()).append('.').append(frame.getMethodName());
        }
        if (frames.length > frameCount) {
            trace.append("\n  나머지 Stack Frame 생략");
        }
        log.debug(trace.toString());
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
            List<Fact> values,
            List<AdapterDiagnostic> diagnostics,
            Set<String> conflictIds,
            Set<String> conflictingEvidenceIds
    ) {
        boolean hasConflict = false;
        for (Fact value : values) {
            if (target.contains(value)) {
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
            if (target.stream().anyMatch(existing -> existing.id().equals(value.id()))) {
                hasConflict = true;
                if (conflictIds.add(value.id())) {
                    diagnostics.add(new AdapterDiagnostic(
                            adapterId, ErrorCode.INVALID_STATE,
                            "Adapter [" + adapterId + "] Fact ID 충돌: " + value.id()));
                }
                continue;
            }
            target.add(value);
        }
        return hasConflict;
    }

    // 기존 또는 동일 결과 내에서 서로 다른 내용으로 중복된 Evidence ID 추출
    private Set<String> conflictingEvidenceIds(List<Evidence> target, List<Evidence> values) {
        Map<String, Evidence> knownById = new LinkedHashMap<>();
        for (Evidence value : target) {
            knownById.putIfAbsent(value.id(), value);
        }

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
            List<Evidence> values,
            List<AdapterDiagnostic> diagnostics,
            Set<String> conflictIds
    ) {
        boolean hasConflict = false;
        for (Evidence value : values) {
            if (target.contains(value)) {
                continue;
            }
            if (target.stream().anyMatch(existing -> existing.id().equals(value.id()))) {
                hasConflict = true;
                if (conflictIds.add(value.id())) {
                    diagnostics.add(new AdapterDiagnostic(
                            adapterId, ErrorCode.INVALID_STATE,
                            "Adapter [" + adapterId + "] Evidence ID 충돌: " + value.id()));
                }
                continue;
            }
            target.add(value);
        }
        return hasConflict;
    }
}
