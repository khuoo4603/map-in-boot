package com.mapinboot.security.finding;

import com.mapinboot.security.common.SecurityConstants;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.error.FindingEvaluationException;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.finding.Finding;
import com.mapinboot.core.finding.FindingEvaluation;
import com.mapinboot.core.finding.FindingEvaluator;
import com.mapinboot.core.graph.model.GraphEdge;
import com.mapinboot.core.graph.model.GraphNode;
import com.mapinboot.core.graph.model.SecurityGraph;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.jeasy.rules.api.Facts;
import org.jeasy.rules.api.Rule;
import org.jeasy.rules.api.RuleListener;
import org.jeasy.rules.api.Rules;
import org.jeasy.rules.api.RulesEngineParameters;
import org.jeasy.rules.core.DefaultRulesEngine;

// 7개 Security Finding Rule의 단일 평가 진입점
public class SecurityRuleEngine implements FindingEvaluator {
    private static final Log log = LogFactory.getLog(SecurityRuleEngine.class);
    private static final String REPORT_FACT = "analysisReport";
    private static final String FINDINGS_FACT = "findings";
    private static final String DIAGNOSTICS_FACT = "diagnostics";
    private static final String COVERAGE_DIAGNOSTIC_PREFIX = "finding-coverage:";

    private final DefaultRulesEngine rulesEngine;
    private final Rules rules;

    public SecurityRuleEngine() {
        ChainMissingFindingRule chainMissingRule = new ChainMissingFindingRule();
        ChainOrderFindingRule chainOrderRule = new ChainOrderFindingRule();
        PublicEndpointFindingRule publicEndpointRule = new PublicEndpointFindingRule();
        MethodMismatchFindingRule methodMismatchRule = new MethodMismatchFindingRule();
        FilterOrderFindingRule filterOrderRule = new FilterOrderFindingRule();
        ObjectBindingFindingRule objectBindingRule = new ObjectBindingFindingRule();
        StateBypassFindingRule stateBypassRule = new StateBypassFindingRule();

        List<Rule> registeredRules = List.of(
                new FindingRule("CHAIN_MISSING", 1, chainMissingRule::evaluate),
                new FindingRule("CHAIN_ORDER", 2, chainOrderRule::evaluate),
                new FindingRule("PUBLIC_ENDPOINT", 3, publicEndpointRule::evaluate),
                new FindingRule("METHOD_MISMATCH", 4, methodMismatchRule::evaluate),
                new FindingRule("FILTER_ORDER", 5, filterOrderRule::evaluate),
                new FindingRule("OBJECT_BINDING", 6, objectBindingRule::evaluate),
                new FindingRule("STATE_BYPASS", 7, stateBypassRule::evaluate));
        this.rulesEngine = new DefaultRulesEngine(parameters());
        this.rules = rules(registeredRules);
        this.rulesEngine.registerRuleListener(new FindingRuleListener());
    }

    SecurityRuleEngine(List<Rule> registeredRules) {
        this.rulesEngine = new DefaultRulesEngine(parameters());
        this.rules = rules(registeredRules);
        this.rulesEngine.registerRuleListener(new FindingRuleListener());
    }

    @Override
    public List<Finding> evaluate(AnalysisReport report) {
        FindingEvaluation evaluation = evaluateWithDiagnostics(report);
        List<AdapterDiagnostic> failures = evaluation.diagnostics().stream()
                .filter(diagnostic -> !isCoverageDiagnostic(diagnostic))
                .toList();
        if (!failures.isEmpty()) {
            throw new FindingEvaluationException(failures);
        }
        return evaluation.findings();
    }

    @Override
    public FindingEvaluation evaluateWithDiagnostics(AnalysisReport report) {
        return evaluateWithDiagnostics(report, null);
    }

    @Override
    public FindingEvaluation evaluateWithDiagnostics(AnalysisReport report, SecurityGraph graph) {
        // Finding 계산과 Graph 참조 검증을 분리해 근거가 불완전한 연결을 방지
        FindingEvaluation evaluation = evaluateWithoutGraph(report);
        if (graph == null || evaluation.findings().isEmpty()) {
            return evaluation;
        }
        return new FindingEvaluation(linkGraphNodes(evaluation.findings(), report, graph), evaluation.diagnostics());
    }

    private FindingEvaluation evaluateWithoutGraph(AnalysisReport report) {
        List<Finding> findings = new ArrayList<>();
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        Facts facts = new Facts();
        facts.put(REPORT_FACT, report);
        facts.put(FINDINGS_FACT, findings);
        facts.put(DIAGNOSTICS_FACT, diagnostics);
        rulesEngine.fire(rules, facts);
        diagnostics.addAll(ruleCoverageDiagnostics(report));
        return new FindingEvaluation(sortedFindings(findings, diagnostics), List.copyOf(diagnostics));
    }

    private List<AdapterDiagnostic> ruleCoverageDiagnostics(AnalysisReport report) {
        if (report == null || report.collectionReport() == null) {
            return List.of();
        }
        Map<String, AnalysisStatus> collection = report.collectionReport().statusByAdapter();
        Map<String, AnalysisStatus> analysis = report.statusByAdapter();
        AnalysisStatus endpointStatus = collection.get(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING);
        boolean endpointScope = endpointStatus == AnalysisStatus.PARTIAL || endpointStatus == AnalysisStatus.UNKNOWN
                || !FindingData.facts(report, MapInBootConstants.FactType.ENDPOINT_MAPPING).isEmpty();
        if (!endpointScope) {
            return objectAndStateCoverageDiagnostics(report, collection);
        }

        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        if (!FindingData.chainAnalysisReady(report)) {
            diagnostics.add(coverage("CHAIN_MISSING", "Endpoint·SecurityChain·MATCHED_BY 입력의 완전성을 확인하지 못했습니다."));
            diagnostics.add(coverage("CHAIN_ORDER", "Endpoint·SecurityChain·MATCHED_BY 입력의 완전성을 확인하지 못했습니다."));
        }

        PublicEndpointFindingRule publicEndpoint = new PublicEndpointFindingRule();
        AnalysisStatus matchingStatus = analysis.get(SecurityConstants.AdapterId.SECURITY_ENDPOINT_CHAIN_MATCHING);
        if (!publicEndpoint.ready(report) || matchingStatus != AnalysisStatus.READY) {
            diagnostics.add(coverage("PUBLIC_ENDPOINT", "Endpoint·URL 정책·Chain 연결 입력의 전체 범위를 확인하지 못했습니다."));
        }

        MethodMismatchFindingRule methodMismatch = new MethodMismatchFindingRule();
        AnalysisStatus methodCollectionStatus = collection.get(SecurityConstants.AdapterId.SECURITY_METHOD_AUTHORIZATION);
        AnalysisStatus methodAnalysisStatus = analysis.get(SecurityConstants.AdapterId.SECURITY_METHOD_AUTHORIZATION_ANALYSIS);
        if (!methodMismatch.ready(report) || methodCollectionStatus != AnalysisStatus.READY
                || matchingStatus != AnalysisStatus.READY || methodAnalysisStatus != AnalysisStatus.READY) {
            diagnostics.add(coverage("METHOD_MISMATCH", "URL 정책·Method Security 입력의 전체 범위를 확인하지 못했습니다."));
        }

        FilterOrderFindingRule filterOrder = new FilterOrderFindingRule();
        AnalysisStatus chainStatus = collection.get(SecurityConstants.AdapterId.SECURITY_CHAIN);
        if (!filterOrder.available(report) || chainStatus != AnalysisStatus.READY) {
            diagnostics.add(coverage("FILTER_ORDER", "SecurityChain·Filter 등록 입력의 전체 범위를 확인하지 못했습니다."));
        }
        diagnostics.addAll(objectAndStateCoverageDiagnostics(report, collection));
        return diagnostics;
    }

    private List<AdapterDiagnostic> objectAndStateCoverageDiagnostics(
            AnalysisReport report,
            Map<String, AnalysisStatus> collectionStatuses
    ) {
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        if (incompleteCollector(collectionStatuses.get("security-object-authorization"))
                || hasIncompletePaths(report, MapInBootConstants.FactType.OBJECT_ACCESS_PATH)) {
            diagnostics.add(coverage("OBJECT_BINDING", "일부 객체 접근 경로의 근거가 불완전합니다."));
        }
        if (incompleteCollector(collectionStatuses.get("security-business-state"))
                || hasIncompletePaths(report, MapInBootConstants.FactType.BUSINESS_STATE_EVALUATION)) {
            diagnostics.add(coverage("STATE_BYPASS", "일부 업무 상태 경로의 근거가 불완전합니다."));
        }
        return diagnostics;
    }

    private boolean incompleteCollector(AnalysisStatus status) {
        return status == AnalysisStatus.PARTIAL || status == AnalysisStatus.UNKNOWN;
    }

    private boolean hasIncompletePaths(AnalysisReport report, String factType) {
        return FindingData.facts(report, factType).stream().anyMatch(fact ->
                "INCOMPLETE".equals(fact.attributes().get(MapInBootConstants.FactAttribute.COVERAGE))
                        || "UNRESOLVED".equals(fact.attributes().get(MapInBootConstants.FactAttribute.PATH_OUTCOME)));
    }

    private AdapterDiagnostic coverage(String ruleId, String summary) {
        return new AdapterDiagnostic(COVERAGE_DIAGNOSTIC_PREFIX + ruleId, ErrorCode.INVALID_STATE,
                "Finding Rule [" + ruleId + "] 평가 범위 불완전: " + summary);
    }

    private boolean isCoverageDiagnostic(AdapterDiagnostic diagnostic) {
        return diagnostic != null && diagnostic.errorCode() == ErrorCode.INVALID_STATE
                && diagnostic.adapterId() != null && diagnostic.adapterId().startsWith(COVERAGE_DIAGNOSTIC_PREFIX);
    }

    // 실제 Graph Node가 유일하게 대응되는 신규 Finding에만 참조 ID 연결
    private List<Finding> linkGraphNodes(List<Finding> findings, AnalysisReport report, SecurityGraph graph) {
        return findings.stream()
                .map(finding -> {
                    if ("OBJECT_BINDING".equals(finding.ruleId())) {
                        return withNodeIds(finding, matchingObjectNodeIds(finding, report, graph));
                    }
                    if ("STATE_BYPASS".equals(finding.ruleId())) {
                        return withNodeIds(finding, matchingStateNodeIds(finding, report, graph));
                    }
                    if ("FILTER_ORDER".equals(finding.ruleId())) {
                        return withGraphReferences(finding, matchingFilterOrderReferences(finding, report, graph));
                    }
                    return finding;
                })
                .toList();
    }

    // FILTER_ORDER Finding의 Endpoint·Chain·Filter·Relation 일대일 대응 확인
    private GraphReferences matchingFilterOrderReferences(
            Finding finding,
            AnalysisReport report,
            SecurityGraph graph
    ) {
        List<FilterOrderFindingRule.FilterOrderTarget> candidates = new FilterOrderFindingRule().targets(report).stream()
                .filter(target -> finding.id().equals(new FindingIdGenerator().generate(
                        "FILTER_ORDER", List.of(
                                target.endpoint().subjectKey(), target.chain().subjectKey(),
                                target.guard().subjectKey(), target.provider().subjectKey()))))
                .filter(target -> sameIds(finding.evidenceIds(), target.evidenceIds()))
                .toList();
        if (candidates.size() != 1) {
            return GraphReferences.empty();
        }
        FilterOrderFindingRule.FilterOrderTarget target = candidates.get(0);
        String endpointId = uniqueNodeId(graph, target.endpoint(), NodeType.ENDPOINT);
        String chainId = uniqueNodeId(graph, target.chain(), NodeType.SECURITY_CHAIN);
        String guardId = uniqueNodeId(graph, target.guard(), NodeType.FILTER);
        String providerId = uniqueNodeId(graph, target.provider(), NodeType.FILTER);
        if (endpointId == null || chainId == null || guardId == null || providerId == null) {
            return GraphReferences.empty();
        }

        String matchedById = uniqueEdgeId(graph, target.matchedBy(), endpointId, chainId);
        String guardRelationId = uniqueEdgeId(graph, target.guardRelation(), chainId, guardId);
        String providerRelationId = uniqueEdgeId(graph, target.providerRelation(), chainId, providerId);
        if (matchedById == null || guardRelationId == null || providerRelationId == null) {
            return GraphReferences.empty();
        }
        return new GraphReferences(
                List.of(endpointId, chainId, guardId, providerId).stream().distinct().sorted().toList(),
                List.of(matchedById, guardRelationId, providerRelationId).stream().distinct().sorted().toList());
    }

    private List<String> matchingObjectNodeIds(Finding finding, AnalysisReport report, SecurityGraph graph) {
        Set<String> availableEvidence = evidenceIds(report);
        List<ObjectBindingFacts> candidates = objectBindingFacts(report, availableEvidence).stream()
                .filter(candidate -> finding.id().equals(new FindingIdGenerator().generate(
                        "OBJECT_BINDING", List.of(
                                candidate.requirement().subjectKey(), candidate.path().subjectKey()))))
                .toList();
        if (candidates.size() != 1) {
            return List.of();
        }
        ObjectBindingFacts candidate = candidates.get(0);
        return nodeIdsForFacts(graph, List.of(candidate.requirement(), candidate.path()));
    }

    private List<String> matchingStateNodeIds(Finding finding, AnalysisReport report, SecurityGraph graph) {
        Set<String> availableEvidence = evidenceIds(report);
        List<StateBypassFacts> candidates = stateBypassFacts(report, availableEvidence).stream()
                .filter(candidate -> finding.id().equals(new FindingIdGenerator().generate(
                        "STATE_BYPASS", List.of(
                                candidate.requirement().subjectKey(), candidate.evaluation().subjectKey()))))
                .toList();
        if (candidates.size() != 1) {
            return List.of();
        }
        StateBypassFacts candidate = candidates.get(0);
        return nodeIdsForFacts(graph, List.of(candidate.requirement(), candidate.evaluation()));
    }

    private List<ObjectBindingFacts> objectBindingFacts(AnalysisReport report, Set<String> availableEvidence) {
        List<Fact> requirements = FindingData.facts(report, MapInBootConstants.FactType.OBJECT_AUTHORIZATION_REQUIREMENT);
        List<Fact> paths = FindingData.facts(report, MapInBootConstants.FactType.OBJECT_ACCESS_PATH);
        return requirements.stream()
                .filter(requirement -> FindingData.hasEvidence(requirement, availableEvidence))
                .flatMap(requirement -> paths.stream()
                        .filter(path -> matches(requirement, path)
                                && Set.of("UNGUARDED", "SOURCE_MISMATCH").contains(path.attributes().get(MapInBootConstants.FactAttribute.PATH_OUTCOME))
                                && "COMPLETE_SUPPORTED_PATH".equals(path.attributes().get(MapInBootConstants.FactAttribute.COVERAGE))
                                && FindingData.hasEvidence(path, availableEvidence))
                        .map(path -> new ObjectBindingFacts(requirement, path)))
                .distinct()
                .toList();
    }

    private List<StateBypassFacts> stateBypassFacts(AnalysisReport report, Set<String> availableEvidence) {
        List<Fact> requirements = FindingData.facts(report, MapInBootConstants.FactType.BUSINESS_SECURITY_STATE).stream()
                .filter(fact -> MapInBootConstants.StateAction.REQUIRES.equals(fact.attributes().get(MapInBootConstants.FactAttribute.STATE_ACTION)))
                .toList();
        List<Fact> evaluations = FindingData.facts(report, MapInBootConstants.FactType.BUSINESS_STATE_EVALUATION);
        return requirements.stream()
                .filter(requirement -> FindingData.hasEvidence(requirement, availableEvidence))
                .flatMap(requirement -> evaluations.stream()
                        .filter(evaluation -> matches(requirement, evaluation)
                                && "BYPASS_PATH".equals(evaluation.attributes().get(MapInBootConstants.FactAttribute.PATH_OUTCOME))
                                && "COMPLETE_SUPPORTED_PATH".equals(evaluation.attributes().get(MapInBootConstants.FactAttribute.COVERAGE))
                                && FindingData.hasEvidence(evaluation, availableEvidence))
                        .map(evaluation -> new StateBypassFacts(requirement, evaluation)))
                .distinct()
                .toList();
    }

    private boolean matches(Fact requirement, Fact path) {
        if (MapInBootConstants.FactType.OBJECT_ACCESS_PATH.equals(path.type())) {
            return same(requirement.attributes().get(MapInBootConstants.FactAttribute.HANDLER), path.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                    && same(requirement.attributes().get(MapInBootConstants.FactAttribute.RESOURCE_TYPE), path.attributes().get(MapInBootConstants.FactAttribute.RESOURCE_TYPE))
                    && same(requirement.subjectKey(), path.attributes().get(MapInBootConstants.FactAttribute.REQUIREMENT_KEY));
        }
        return same(requirement.subjectKey(), path.attributes().get(MapInBootConstants.FactAttribute.REQUIREMENT_KEY))
                && same(requirement.attributes().get(MapInBootConstants.FactAttribute.HANDLER), path.attributes().get(MapInBootConstants.FactAttribute.HANDLER))
                && same(requirement.attributes().get(MapInBootConstants.FactAttribute.STATE_NAME), path.attributes().get(MapInBootConstants.FactAttribute.STATE_NAME))
                && requirement.attributes().getOrDefault(SecurityConstants.FactAttribute.CLAIM, "")
                .equals(path.attributes().getOrDefault(MapInBootConstants.FactAttribute.CLAIM_NAME, ""));
    }

    private Set<String> evidenceIds(AnalysisReport report) {
        return report.evidence().stream()
                .filter(evidence -> evidence != null && !isBlank(evidence.id()))
                .map(Evidence::id)
                .collect(Collectors.toSet());
    }

    private List<String> nodeIdsForFacts(SecurityGraph graph, List<Fact> facts) {
        List<String> nodeIds = new ArrayList<>();
        for (Fact fact : facts) {
            List<GraphNode> candidates = graph.nodes().stream()
                    .filter(node -> matchesFactNode(node, fact))
                    .toList();
            if (candidates.size() != 1) {
                return List.of();
            }
            nodeIds.add(candidates.get(0).id());
        }
        return nodeIds.stream().distinct().sorted().toList();
    }

    // Fact와 Graph Node의 구조·Evidence 유일성 확인
    private String uniqueNodeId(SecurityGraph graph, Fact fact, NodeType type) {
        List<GraphNode> candidates = graph.nodes().stream()
                .filter(node -> matchesFactNode(node, fact, type))
                .toList();
        return candidates.size() == 1 ? candidates.get(0).id() : null;
    }

    // Relation과 Graph Edge의 방향·속성·Evidence 유일성 확인
    private String uniqueEdgeId(SecurityGraph graph, Relation relation,
                                String sourceId, String targetId) {
        List<GraphEdge> candidates = graph.edges().stream()
                .filter(edge -> edge.type() == relation.type()
                        && sourceId.equals(edge.sourceId())
                        && targetId.equals(edge.targetId())
                        && edge.confidence() == relation.confidence()
                        && edge.attributes().entrySet().stream()
                        .allMatch(entry -> entry.getValue().equals(relation.attributes().get(entry.getKey())))
                        && edge.evidenceIds().containsAll(relation.evidenceIds()))
                .toList();
        return candidates.size() == 1 ? candidates.get(0).id() : null;
    }

    private boolean sameIds(List<String> first, Set<String> second) {
        return first.size() == second.size() && second.containsAll(first);
    }

    private boolean matchesFactNode(GraphNode node, Fact fact) {
        if (node.type() != expectedNodeType(fact.type()) || !fact.subjectKey().equals(node.label())
                || !node.evidenceIds().containsAll(fact.evidenceIds())) {
            return false;
        }
        if (MapInBootConstants.FactType.BUSINESS_SECURITY_STATE.equals(fact.type())) {
            if (node.attributes().containsKey(MapInBootConstants.GraphAttribute.FACT_TYPE)) {
                return false;
            }
        } else if (!fact.type().equals(node.attributes().get(MapInBootConstants.GraphAttribute.FACT_TYPE))) {
            return false;
        }
        return fact.attributes().entrySet().stream()
                .allMatch(entry -> entry.getValue().equals(node.attributes().get(entry.getKey())));
    }

    private boolean matchesFactNode(GraphNode node, Fact fact, NodeType expectedType) {
        return node.type() == expectedType
                && fact.subjectKey().equals(node.label())
                && node.evidenceIds().containsAll(fact.evidenceIds())
                && fact.attributes().entrySet().stream()
                .allMatch(entry -> entry.getValue().equals(node.attributes().get(entry.getKey())));
    }

    private NodeType expectedNodeType(String factType) {
        return MapInBootConstants.FactType.BUSINESS_SECURITY_STATE.equals(factType)
                || MapInBootConstants.FactType.BUSINESS_STATE_EVALUATION.equals(factType)
                ? NodeType.BUSINESS_SECURITY_STATE : NodeType.AUTHORIZATION;
    }

    private boolean same(String first, String second) {
        return !isBlank(first) && first.equals(second);
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private Finding withNodeIds(Finding finding, List<String> nodeIds) {
        if (nodeIds.isEmpty()) {
            return finding;
        }
        return new Finding(finding.id(), finding.ruleId(), finding.title(), finding.description(),
                finding.confidence(), nodeIds, finding.edgeIds(), finding.evidenceIds(), finding.guide());
    }

    // 완전한 Graph 참조 세트에 한정한 Finding 재구성
    private Finding withGraphReferences(Finding finding, GraphReferences references) {
        if (references.nodeIds().isEmpty() || references.edgeIds().isEmpty()) {
            return finding;
        }
        return new Finding(finding.id(), finding.ruleId(), finding.title(), finding.description(),
                finding.confidence(), references.nodeIds(), references.edgeIds(), finding.evidenceIds(), finding.guide());
    }

    private static Rules rules(List<Rule> registeredRules) {
        Rules rules = new Rules();
        registeredRules.forEach(rules::register);
        return rules;
    }

    private static RulesEngineParameters parameters() {
        return new RulesEngineParameters()
                .skipOnFirstAppliedRule(false)
                .skipOnFirstFailedRule(false)
                .skipOnFirstNonTriggeredRule(false);
    }

    private List<Finding> sortedFindings(List<Finding> findings, List<AdapterDiagnostic> diagnostics) {
        Map<String, Finding> findingsById = new TreeMap<>();
        Set<String> conflictingIds = new HashSet<>();
        for (Finding finding : findings) {
            if (finding == null || finding.id() == null || finding.id().isBlank()) {
                addFindingEngineDiagnostic(diagnostics);
                continue;
            }
            if (conflictingIds.contains(finding.id())) {
                continue;
            }
            Finding existing = findingsById.putIfAbsent(finding.id(), finding);
            if (existing != null && !existing.equals(finding)) {
                findingsById.remove(finding.id());
                conflictingIds.add(finding.id());
                addFindingEngineDiagnostic(diagnostics);
            }
        }
        return List.copyOf(findingsById.values());
    }

    private void addFindingEngineDiagnostic(List<AdapterDiagnostic> diagnostics) {
        if (diagnostics.stream().noneMatch(diagnostic -> "finding-engine".equals(diagnostic.adapterId()))) {
            diagnostics.add(new AdapterDiagnostic("finding-engine", ErrorCode.INVALID_STATE,
                    "Finding 식별 누락 또는 충돌"));
        }
    }

    private record FindingRule(
            String name,
            int priority,
            Function<AnalysisReport, List<Finding>> evaluator
    ) implements Rule {
        @Override
        public String getName() {
            return name;
        }

        @Override
        public int getPriority() {
            return priority;
        }

        @Override
        public int compareTo(Rule other) {
            return Integer.compare(priority, other.getPriority());
        }

        @Override
        public boolean evaluate(Facts facts) {
            return true;
        }

        @Override
        public void execute(Facts facts) {
            AnalysisReport report = facts.get(REPORT_FACT);
            List<Finding> findings = facts.get(FINDINGS_FACT);
            List<Finding> evaluated = evaluator.apply(report);
            if (evaluated == null) {
                throw new IllegalStateException("Finding Rule 결과가 없습니다.");
            }
            findings.addAll(evaluated);
        }
    }

    private static final class FindingRuleListener implements RuleListener {
        @Override
        public void onEvaluationError(Rule rule, Facts facts, Exception exception) {
            logSafeTrace(exception);
            addDiagnostic(rule, facts);
        }

        @Override
        public void onFailure(Rule rule, Facts facts, Exception exception) {
            logSafeTrace(exception);
            addDiagnostic(rule, facts);
        }

        private void logSafeTrace(Exception exception) {
            if (!log.isDebugEnabled()) {
                return;
            }
            StringBuilder trace = new StringBuilder("[Map in Boot] Finding Rule 안전 진단 상세 | 원인 ")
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

        private void addDiagnostic(Rule rule, Facts facts) {
            List<AdapterDiagnostic> diagnostics = facts.get(DIAGNOSTICS_FACT);
            String adapterId = "finding-rule:" + rule.getName();
            if (diagnostics.stream().noneMatch(item -> adapterId.equals(item.adapterId()))) {
                diagnostics.add(new AdapterDiagnostic(adapterId, ErrorCode.ADAPTER_FAILED,
                        "Finding Rule 실행 실패"));
            }
        }
    }

    private record ObjectBindingFacts(Fact requirement, Fact path) {
    }

    private record StateBypassFacts(Fact requirement, Fact evaluation) {
    }

    private record GraphReferences(List<String> nodeIds, List<String> edgeIds) {
        private static GraphReferences empty() {
            return new GraphReferences(List.of(), List.of());
        }
    }
}
