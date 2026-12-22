package com.mapinboot.starter.web.api;

import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.snapshot.Snapshot;
import com.mapinboot.starter.autoconfigure.MapInBootProperties;
import com.mapinboot.starter.bootstrap.MapInBootBootstrap;
import com.mapinboot.starter.web.access.WebAccessGuard;
import com.mapinboot.starter.web.MapInBootWebPaths;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.http.HttpHeaders;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.core.env.Environment;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

// 현재 실행 상태와 보존 Snapshot 메타데이터의 읽기 전용 조회 API
@RestController
@RequestMapping(MapInBootWebPaths.API)
@ConditionalOnProperty(prefix = "mapinboot", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(prefix = "mapinboot.web", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(name = "org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping")
public class StatusController {
    private final MapInBootBootstrap bootstrap;
    private final MapInBootProperties properties;
    private final Environment environment;

    public StatusController(
            MapInBootBootstrap bootstrap, MapInBootProperties properties, Environment environment) {
        this.bootstrap = bootstrap;
        this.properties = properties;
        this.environment = environment;
    }

    @GetMapping(MapInBootWebPaths.STATUS_SUFFIX)
    public ResponseEntity<?> status(HttpServletRequest request) {
        HttpStatus denied = WebAccessGuard.deniedStatus(request, properties, environment);
        if (denied != null) {
            return ResponseEntity.status(denied).header(HttpHeaders.CACHE_CONTROL, "no-store").build();
        }
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(StatusResponse.from(bootstrap));
    }

    public record StatusResponse(
            String phase,
            Map<String, AnalysisStatus> collectionStatuses,
            Map<String, AnalysisStatus> analysisStatuses,
            List<DiagnosticResponse> diagnostics,
            boolean persistedSnapshotPresent,
            String persistedSnapshotId,
            Instant persistedCapturedAt,
            String errorCode,
            String currentSnapshotId,
            Instant currentCapturedAt,
            String currentSdkVersion,
            String currentInstanceId,
            String persistedSnapshotSdkVersion,
            String persistedSnapshotInstanceId
    ) {
        static StatusResponse from(MapInBootBootstrap bootstrap) {
            CollectionReport collection = bootstrap.collectionReport();
            AnalysisReport analysis = bootstrap.analysisReport();
            Snapshot current = bootstrap.snapshot();
            Snapshot persisted = bootstrap.persistedSnapshot();
            List<DiagnosticResponse> diagnostics = new ArrayList<>();
            if (collection != null) {
                diagnostics.addAll(toDiagnostics(collection.diagnostics()));
            }
            if (analysis != null) {
                diagnostics.addAll(toDiagnostics(analysis.diagnostics()));
            }
            diagnostics.addAll(toDiagnostics(bootstrap.findingDiagnostics()));
            diagnostics.addAll(toDiagnostics(bootstrap.snapshotDiagnostics()));
            return new StatusResponse(
                    bootstrap.executionPhase(),
                    collection == null ? Map.of() : collection.statusByAdapter(),
                    analysis == null ? Map.of() : analysis.statusByAdapter(),
                    List.copyOf(diagnostics),
                    persisted != null,
                    persisted == null ? null : persisted.snapshotId(),
                    persisted == null ? null : persisted.capturedAt(),
                    bootstrap.failureCode(),
                    current == null ? null : current.snapshotId(),
                    current == null ? null : current.capturedAt(),
                    current == null ? null : current.sdkVersion(),
                    current == null ? null : current.instanceId(),
                    persisted == null ? null : persisted.sdkVersion(),
                    persisted == null ? null : persisted.instanceId());
        }

        public static List<DiagnosticResponse> toDiagnostics(List<AdapterDiagnostic> diagnostics) {
            return diagnostics.stream()
                    .filter(Objects::nonNull)
                    .map(diagnostic -> new DiagnosticResponse(
                            diagnostic.adapterId(),
                            diagnostic.errorCode() == null ? null : diagnostic.errorCode().getCode(),
                            diagnosticSummary(diagnostic)))
                    .toList();
        }

        // 상세 진단 원인 보존 및 설명 누락 시 공통 오류 설명 대체
        private static String diagnosticSummary(AdapterDiagnostic diagnostic) {
            if (diagnostic.summary() != null && !diagnostic.summary().isBlank()) {
                return diagnostic.summary();
            }
            return diagnostic.errorCode() == null
                    ? "Adapter 진단 설명 없음"
                    : diagnostic.errorCode().getDescription();
        }
    }

    public record DiagnosticResponse(String adapterId, String errorCode, String summary) {
    }
}
