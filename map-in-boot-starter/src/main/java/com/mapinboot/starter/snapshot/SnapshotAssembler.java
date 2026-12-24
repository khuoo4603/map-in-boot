package com.mapinboot.starter.snapshot;

import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.FindingEvaluationException;
import com.mapinboot.core.common.error.MapInBootException;
import com.mapinboot.core.common.SafeStackTraceFormatter;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.finding.Finding;
import com.mapinboot.core.finding.FindingEvaluation;
import com.mapinboot.core.finding.FindingEvaluator;
import com.mapinboot.core.graph.GraphBuilder;
import com.mapinboot.core.graph.GraphFingerprintGenerator;
import com.mapinboot.core.graph.model.GraphEdge;
import com.mapinboot.core.graph.model.GraphNode;
import com.mapinboot.core.graph.model.SecurityGraph;
import com.mapinboot.core.snapshot.Snapshot;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureAssembler;
import java.time.Instant;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

// AnalysisReport 기반 Graph·Finding·Snapshot 조립
public class SnapshotAssembler {
    private static final Log log = LogFactory.getLog(SnapshotAssembler.class);
    private static final String SDK_VERSION_RESOURCE = "META-INF/map-in-boot-version.properties";
    private final GraphBuilder graphBuilder = new GraphBuilder();
    private final GraphFingerprintGenerator fingerprintGenerator = new GraphFingerprintGenerator();
    private final EvidenceDisplayCodeResolver evidenceDisplayCodeResolver = new EvidenceDisplayCodeResolver();
    private final List<FindingEvaluator> findingEvaluators;
    private final String sdkVersion;
    private final boolean detailedDebugEnabled;

    public SnapshotAssembler(List<FindingEvaluator> findingEvaluators) {
        this(findingEvaluators, loadSdkVersion(), false);
    }

    public SnapshotAssembler(List<FindingEvaluator> findingEvaluators, boolean detailedDebugEnabled) {
        this(findingEvaluators, loadSdkVersion(), detailedDebugEnabled);
    }

    SnapshotAssembler(List<FindingEvaluator> findingEvaluators, String sdkVersion) {
        this(findingEvaluators, sdkVersion, false);
    }

    private SnapshotAssembler(
            List<FindingEvaluator> findingEvaluators, String sdkVersion, boolean detailedDebugEnabled) {
        if (findingEvaluators == null || sdkVersion == null || sdkVersion.isBlank()) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "Snapshot 조립 설정이 올바르지 않습니다.");
        }
        this.findingEvaluators = List.copyOf(findingEvaluators);
        this.sdkVersion = sdkVersion;
        this.detailedDebugEnabled = detailedDebugEnabled;
    }

    public Snapshot assemble(AnalysisReport report, String serviceId, String instanceId, String applicationVersion,
                             RuntimeArchitecture runtimeArchitecture) {
        SnapshotAssemblyResult assembly = assembleWithDiagnostics(
                report, serviceId, instanceId, applicationVersion, runtimeArchitecture);
        List<AdapterDiagnostic> failures = assembly.findingDiagnostics().stream()
                .filter(diagnostic -> !isCoverageDiagnostic(diagnostic))
                .toList();
        if (!failures.isEmpty()) {
            throw new FindingEvaluationException(failures);
        }
        return assembly.snapshot();
    }

    // 독립 Rule 결과와 실패 진단을 함께 보존하는 실행 경로
    public SnapshotAssemblyResult assembleWithDiagnostics(
            AnalysisReport report, String serviceId, String instanceId, String applicationVersion,
            RuntimeArchitecture runtimeArchitecture) {
        if (report == null || report.collectionReport() == null || isBlank(serviceId) || isBlank(instanceId)
                || runtimeArchitecture == null) {
            throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Snapshot 조립 입력이 올바르지 않습니다.");
        }
        if (findingEvaluators.size() > 1) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "FindingEvaluator가 중복 등록되었습니다.");
        }

        long assemblyStartedAt = System.nanoTime();
        // 같은 AnalysisReport로 Graph·Finding을 만든 뒤 상태와 Evidence 표시 코드를 묶어 검증
        long stageStartedAt = System.nanoTime();
        SecurityGraph graph = graphBuilder.build(serviceId, report);
        logStageTiming("graphBuild", System.nanoTime() - stageStartedAt);
        stageStartedAt = System.nanoTime();
        String graphFingerprint = fingerprintGenerator.generate(graph);
        logStageTiming("fingerprint", System.nanoTime() - stageStartedAt);
        stageStartedAt = System.nanoTime();
        FindingEvaluation evaluation = evaluateFindings(report, graph);
        logStageTiming("findingEvaluation", System.nanoTime() - stageStartedAt);
        List<Finding> findings = evaluation.findings();
        Map<String, AnalysisStatus> analysisStatus = mergeStatuses(report.collectionReport(), report);
        addFindingStatuses(analysisStatus, evaluation);
        stageStartedAt = System.nanoTime();
        validateSnapshotContents(graph, report.evidence(), findings, analysisStatus);
        logStageTiming("assemblyValidation", System.nanoTime() - stageStartedAt);
        stageStartedAt = System.nanoTime();
        Map<String, String> evidenceDisplayCodes = evidenceDisplayCodeResolver.resolve(
                report.collectionReport(), report, report.evidence());
        logStageTiming("evidenceDisplayCodes", System.nanoTime() - stageStartedAt);

        Snapshot snapshot = new Snapshot(
                UUID.randomUUID().toString(),
                Instant.now(),
                Snapshot.CURRENT_SCHEMA_VERSION,
                sdkVersion,
                serviceId,
                instanceId,
                isBlank(applicationVersion) ? "UNKNOWN" : applicationVersion,
                graphFingerprint,
                graph.nodes(),
                graph.edges(),
                report.evidence(),
                findings,
                analysisStatus,
                evidenceDisplayCodes,
                runtimeArchitecture);
        stageStartedAt = System.nanoTime();
        validateSnapshot(snapshot, graphFingerprint);
        logStageTiming("snapshotValidation", System.nanoTime() - stageStartedAt);
        logStageTiming("assemblyTotal", System.nanoTime() - assemblyStartedAt);
        return new SnapshotAssemblyResult(snapshot, evaluation.diagnostics());
    }

    private void logStageTiming(String stage, long elapsedNanos) {
        if (detailedDebugEnabled && log.isDebugEnabled()) {
            log.debug("[Map in Boot] 조립 단계 시간(ms) | " + stage + "="
                    + Math.max(0L, elapsedNanos) / 1_000_000);
        }
    }

    static void validateSnapshot(Snapshot snapshot) {
        validateSnapshot(snapshot, null);
    }

    private static void validateSnapshot(Snapshot snapshot, String knownGraphFingerprint) {
        if (snapshot == null || isBlank(snapshot.snapshotId()) || snapshot.capturedAt() == null
                || isBlank(snapshot.schemaVersion()) || isBlank(snapshot.sdkVersion())
                || isBlank(snapshot.serviceId()) || isBlank(snapshot.instanceId())
                || isBlank(snapshot.applicationVersion()) || isBlank(snapshot.graphFingerprint())) {
            invalidSnapshot("Snapshot 필수 필드가 없습니다.");
        }
        SecurityGraph graph = new SecurityGraph(snapshot.nodes(), snapshot.edges());
        for (GraphNode node : graph.nodes()) {
            if (!snapshot.serviceId().equals(node.serviceId())) {
                invalidSnapshot("Snapshot serviceId와 Graph Node serviceId가 일치하지 않습니다.");
            }
        }
        validateSnapshotContents(graph, snapshot.evidence(), snapshot.findings(), snapshot.analysisStatus());
        if (!"2".equals(snapshot.schemaVersion())
                && !Snapshot.CURRENT_SCHEMA_VERSION.equals(snapshot.schemaVersion())) {
            throw new MapInBootException(ErrorCode.UNSUPPORTED_SCHEMA, "지원하지 않는 Snapshot schemaVersion입니다.");
        }
        validateEvidenceDisplayCodes(snapshot.evidence(), snapshot.evidenceDisplayCodes());
        RuntimeArchitectureAssembler.validate(snapshot.runtimeArchitecture());
        Set<String> graphNodeIds = new HashSet<>(graph.nodes().stream().map(GraphNode::id).toList());
        for (var component : snapshot.runtimeArchitecture().components()) {
            if (component.graphNodeIds().stream().anyMatch(id -> !graphNodeIds.contains(id))) {
                invalidSnapshot("Runtime Architecture의 Graph 참조가 없습니다.");
            }
        }
        String calculatedFingerprint = knownGraphFingerprint;
        if (calculatedFingerprint == null) {
            GraphFingerprintGenerator fingerprintGenerator = new GraphFingerprintGenerator();
            calculatedFingerprint = fingerprintGenerator.generate(graph);
        }
        if (!snapshot.graphFingerprint().equals(calculatedFingerprint)) {
            invalidSnapshot("Snapshot Graph Fingerprint가 일치하지 않습니다.");
        }
    }

    // 저장 Evidence 집합과 표시 코드 Map의 일대일 구조 검증
    private static void validateEvidenceDisplayCodes(List<Evidence> evidence, Map<String, String> displayCodes) {
        Set<String> evidenceIds = new HashSet<>();
        for (Evidence item : evidence) {
            evidenceIds.add(item.id());
        }
        if (displayCodes == null || !displayCodes.keySet().equals(evidenceIds)) {
            invalidSnapshot("Snapshot Evidence 표시 코드가 저장 Evidence와 일치하지 않습니다.");
        }

        Set<String> uniqueCodes = new HashSet<>();
        for (Map.Entry<String, String> entry : displayCodes.entrySet()) {
            String evidenceId = entry.getKey();
            String code = entry.getValue();
            if (isBlank(evidenceId) || isBlank(code)
                    || !code.matches("[A-Z]{2}-[A-Z][A-Z0-9_]*-[0-9]{3,}")
                    || !uniqueCodes.add(code)) {
                invalidSnapshot("Snapshot Evidence 표시 코드가 중복되거나 올바르지 않습니다.");
            }
        }
    }

    private FindingEvaluation evaluateFindings(AnalysisReport report, SecurityGraph graph) {
        if (findingEvaluators.isEmpty()) {
            return new FindingEvaluation(List.of(), List.of());
        }
        try {
            FindingEvaluation evaluation = findingEvaluators.get(0).evaluateWithDiagnostics(report, graph);
            if (evaluation == null || evaluation.findings() == null
                    || evaluation.findings().stream().anyMatch(finding -> finding == null)) {
                throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Finding 결과가 올바르지 않습니다.");
            }
            return new FindingEvaluation(evaluation.findings(), evaluation.diagnostics());
        } catch (MapInBootException exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw new MapInBootException(ErrorCode.ADAPTER_FAILED, "Finding 평가에 실패했습니다.", exception);
        }
    }

    private void addFindingStatuses(Map<String, AnalysisStatus> statuses, FindingEvaluation evaluation) {
        for (AdapterDiagnostic diagnostic : evaluation.diagnostics()) {
            if (diagnostic == null || isBlank(diagnostic.adapterId())) {
                throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Finding 진단 식별자가 올바르지 않습니다.");
            }
            if (statuses.putIfAbsent(diagnostic.adapterId(), AnalysisStatus.UNKNOWN) != null) {
                throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Finding 상태 식별자가 중복되었습니다.");
            }
        }
    }

    private boolean isCoverageDiagnostic(AdapterDiagnostic diagnostic) {
        return diagnostic.errorCode() == ErrorCode.INVALID_STATE
                && diagnostic.adapterId().startsWith("finding-coverage:");
    }

    private Map<String, AnalysisStatus> mergeStatuses(CollectionReport collectionReport, AnalysisReport analysisReport) {
        Map<String, AnalysisStatus> statuses = new LinkedHashMap<>();
        addStatuses(statuses, collectionReport.statusByAdapter());
        addStatuses(statuses, analysisReport.statusByAdapter());
        return statuses;
    }

    private void addStatuses(Map<String, AnalysisStatus> target, Map<String, AnalysisStatus> source) {
        for (Map.Entry<String, AnalysisStatus> entry : source.entrySet()) {
            if (isBlank(entry.getKey()) || entry.getValue() == null || target.putIfAbsent(entry.getKey(), entry.getValue()) != null) {
                throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Snapshot Adapter 상태가 중복되거나 올바르지 않습니다.");
            }
        }
    }

    static void validateSnapshotContents(
            SecurityGraph graph, List<Evidence> evidence, List<Finding> findings,
            Map<String, AnalysisStatus> analysisStatus) {
        Set<String> nodeIds = new HashSet<>();
        for (GraphNode node : graph.nodes()) {
            if (node == null || isBlank(node.id()) || isBlank(node.label()) || !nodeIds.add(node.id())) {
                invalidSnapshot("Graph Node ID 또는 label이 올바르지 않습니다.");
            }
        }
        Set<String> edgeIds = new HashSet<>();
        for (GraphEdge edge : graph.edges()) {
            if (edge == null || isBlank(edge.id()) || !edgeIds.add(edge.id())
                    || !nodeIds.contains(edge.sourceId()) || !nodeIds.contains(edge.targetId())
                    || edge.confidence() == null) {
                invalidSnapshot("Graph Edge 참조 또는 confidence가 올바르지 않습니다.");
            }
        }
        Set<String> evidenceIds = new HashSet<>();
        for (Evidence item : evidence) {
            if (item == null || isBlank(item.id()) || item.source() == null || isBlank(item.location())
                    || isBlank(item.summary()) || !evidenceIds.add(item.id())) {
                invalidSnapshot("Snapshot Evidence ID가 중복되거나 올바르지 않습니다.");
            }
        }
        for (GraphNode node : graph.nodes()) {
            if (node.evidenceIds().stream().anyMatch(id -> !evidenceIds.contains(id))) {
                invalidSnapshot("Graph Node Evidence 참조가 올바르지 않습니다.");
            }
        }
        for (GraphEdge edge : graph.edges()) {
            if (edge.evidenceIds().stream().anyMatch(id -> !evidenceIds.contains(id))) {
                invalidSnapshot("Graph Edge Evidence 참조가 올바르지 않습니다.");
            }
        }
        Set<String> findingIds = new HashSet<>();
        for (Finding finding : findings) {
            if (finding == null || isBlank(finding.id()) || isBlank(finding.ruleId())
                    || isBlank(finding.title()) || isBlank(finding.description()) || finding.confidence() == null
                    || isBlank(finding.guide()) || !findingIds.add(finding.id())
                    || finding.nodeIds().stream().anyMatch(id -> !nodeIds.contains(id))
                    || finding.edgeIds().stream().anyMatch(id -> !edgeIds.contains(id))
                    || finding.evidenceIds().stream().anyMatch(id -> !evidenceIds.contains(id))) {
                invalidSnapshot("Finding 참조가 Snapshot 객체를 가리키지 않습니다.");
            }
        }
        for (Map.Entry<String, AnalysisStatus> entry : analysisStatus.entrySet()) {
            if (isBlank(entry.getKey()) || entry.getValue() == null) {
                invalidSnapshot("Snapshot 분석 상태가 올바르지 않습니다.");
            }
        }
    }

    private static void invalidSnapshot(String message) {
        throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, message);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    // 부분 Rule 평가를 포함한 Snapshot과 진단 전달
    public record SnapshotAssemblyResult(Snapshot snapshot, List<AdapterDiagnostic> findingDiagnostics) {
        public SnapshotAssemblyResult {
            if (snapshot == null || findingDiagnostics == null) {
                throw new MapInBootException(ErrorCode.INVALID_SNAPSHOT, "Snapshot 조립 결과가 올바르지 않습니다.");
            }
            findingDiagnostics = List.copyOf(findingDiagnostics);
        }
    }

    private static String loadSdkVersion() {
        try (InputStream input = SnapshotAssembler.class.getClassLoader().getResourceAsStream(SDK_VERSION_RESOURCE)) {
            if (input == null) {
                throw new MapInBootException(ErrorCode.INVALID_CONFIG, "SDK 버전 메타데이터가 없습니다.");
            }
            Properties properties = new Properties();
            properties.load(input);
            String version = properties.getProperty("sdk.version");
            if (isBlank(version)) {
                throw new MapInBootException(ErrorCode.INVALID_CONFIG, "SDK 버전 메타데이터가 올바르지 않습니다.");
            }
            return version;
        } catch (IOException exception) {
            throw new MapInBootException(ErrorCode.INVALID_CONFIG, "SDK 버전 메타데이터를 읽지 못했습니다.", exception);
        }
    }
}
