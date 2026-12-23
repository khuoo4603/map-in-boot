package com.mapinboot.security.analyzer;

import com.mapinboot.security.common.SecurityConstants;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.HandlerSignature;

import com.mapinboot.core.analysis.AbstractAnalysisAdapter;
import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisResult;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.error.AdapterDiagnostic;
import com.mapinboot.core.common.error.ErrorCode;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.common.type.NodeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.graph.StableIdGenerator;
import java.io.IOException;
import java.io.InputStream;
import java.lang.annotation.Annotation;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;

// Endpoint Handler와 Method Security 선언의 실제 적용 가능 경로 분석
public class MethodSecurityAnalysisAdapter extends AbstractAnalysisAdapter {
    private static final int MAX_CALL_DEPTH = 2;
    private static final Set<String> METHOD_ANNOTATIONS = Set.of(
            "PRE_AUTHORIZE", "POST_AUTHORIZE", "SECURED", "ROLES_ALLOWED");

    private final StableIdGenerator idGenerator = new StableIdGenerator();

    public MethodSecurityAnalysisAdapter() {
        super(SecurityConstants.AdapterId.SECURITY_METHOD_AUTHORIZATION_ANALYSIS, "URL Endpoint와 Method Security 적용 가능 경로 분석",
                Set.of("SECURED_BY"));
    }

    @Override
    public AnalysisResult analyze(AnalysisContext context) {
        if (context == null || context.collectionReport() == null || isBlank(context.serviceId())) {
            return unknown("분석 입력 또는 서비스 식별자 부재");
        }

        CollectionReport report = context.collectionReport();
        List<Fact> endpoints = AnalysisData.facts(report, MapInBootConstants.FactType.ENDPOINT_MAPPING);
        List<Fact> methods = AnalysisData.facts(report, MapInBootConstants.FactType.METHOD_AUTHORIZATION);
        List<AdapterDiagnostic> diagnostics = new ArrayList<>();
        AnalysisStatus endpointStatus = report.statusByAdapter().get(MapInBootConstants.AdapterId.STARTER_ENDPOINT_MAPPING);
        AnalysisStatus methodStatus = report.statusByAdapter().get(SecurityConstants.AdapterId.SECURITY_METHOD_AUTHORIZATION);

        if (endpointStatus == null) {
            diagnostics.add(diagnostic("Endpoint 수집 상태 부재"));
            return result(List.of(), AnalysisStatus.UNKNOWN, diagnostics);
        }
        if (methodStatus == null) {
            diagnostics.add(diagnostic("Method Security 수집 상태 부재"));
            return result(List.of(), AnalysisStatus.UNKNOWN, diagnostics);
        }
        if (endpointStatus == AnalysisStatus.UNKNOWN || (endpoints.isEmpty() && endpointStatus != AnalysisStatus.READY)) {
            diagnostics.add(diagnostic("Endpoint Fact 부재 또는 수집 상태 UNKNOWN"));
            return result(List.of(), AnalysisStatus.UNKNOWN, diagnostics);
        }
        if (methodStatus == AnalysisStatus.UNKNOWN) {
            diagnostics.add(diagnostic("Method Security Fact 수집 상태 UNKNOWN"));
            return result(List.of(), AnalysisStatus.UNKNOWN, diagnostics);
        }

        boolean partial = endpointStatus != AnalysisStatus.READY || methodStatus != AnalysisStatus.READY;
        if (endpointStatus != AnalysisStatus.READY) {
            diagnostics.add(diagnostic("Endpoint 수집 상태 불완전"));
        }
        if (methodStatus != AnalysisStatus.READY) {
            diagnostics.add(diagnostic("Method Security 수집 상태 불완전"));
        }
        if (methods.isEmpty()) {
            return result(List.of(), partial ? AnalysisStatus.PARTIAL : AnalysisStatus.READY, diagnostics);
        }

        Map<String, List<Fact>> methodsByHandler = methods.stream()
                .filter(fact -> !isBlank(fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER)))
                .collect(Collectors.groupingBy(
                        fact -> fact.attributes().get(MapInBootConstants.FactAttribute.HANDLER),
                        LinkedHashMap::new,
                        Collectors.toList()));
        List<Relation> relations = new ArrayList<>();
        Map<String, Evidence> additionalEvidence = new LinkedHashMap<>();
        UrlAnalysis urlAnalysis = urlAnalysis(context, endpoints, diagnostics);

        for (Fact endpoint : endpoints) {
            Set<String> directlyResolved = new LinkedHashSet<>();
            Set<String> endpointRelatedMethods = new LinkedHashSet<>();
            String handler = endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
            if (isBlank(handler)) {
                partial = true;
                diagnostics.add(diagnostic("Endpoint Handler 구조 부재: " + endpoint.subjectKey()));
                continue;
            }

            for (Fact method : methodsByHandler.getOrDefault(handler, List.of())) {
                directlyResolved.add(method.subjectKey());
                endpointRelatedMethods.add(method.subjectKey());
                Applicability applicability = applicability(method);
                if (applicability != Applicability.CONFIRMED) {
                    partial = true;
                    diagnostics.add(diagnostic("Method Security Advisor 또는 Proxy 적용 여부 미확인: "
                            + method.subjectKey()));
                    continue;
                }
                relations.add(relation(context.serviceId(), endpoint, method,
                        "DIRECT_HANDLER", null));
            }

            for (Fact method : methods) {
                if (directlyResolved.contains(method.subjectKey())) {
                    continue;
                }
                CallPath path = findCallPath(endpoint, method);
                if (path.kind() == CallPathKind.NONE) {
                    continue;
                }
                endpointRelatedMethods.add(method.subjectKey());
                if (path.depthLimitReached()) {
                    partial = true;
                    diagnostics.add(diagnostic("Method Security 호출 경로 분석 한도 도달: "
                            + method.subjectKey()));
                }
                if (path.unreadablePath()) {
                    partial = true;
                    diagnostics.add(diagnostic("Method Security 호출 경로 일부 바이트코드 확인 불가: "
                            + method.subjectKey()));
                }
                if (applicability(method) != Applicability.CONFIRMED) {
                    partial = true;
                    diagnostics.add(diagnostic("Method Security 호출 경로의 Advisor 또는 Proxy 적용 여부 미확인: "
                            + method.subjectKey()));
                    continue;
                }
                if (path.kind() == CallPathKind.EXTERNAL_UNCONFIRMED) {
                    partial = true;
                    diagnostics.add(diagnostic("Spring 관리 Proxy Bean 경유 여부 미확인: "
                            + method.subjectKey()));
                    continue;
                }
                if (path.kind() == CallPathKind.DEPTH_LIMIT) {
                    continue;
                }
                if (path.kind() == CallPathKind.SELF_INVOCATION) {
                    partial = true;
                    Evidence selfInvocation = selfInvocationEvidence(
                            context.serviceId(), endpoint, method, path.location());
                    additionalEvidence.putIfAbsent(selfInvocation.id(), selfInvocation);
                    relations.add(relation(context.serviceId(), endpoint, method,
                            "SELF_INVOCATION", selfInvocation.id(), Confidence.UNKNOWN, "NOT_APPLICABLE"));
                    diagnostics.add(diagnostic("Self Invocation으로 Method Security 보호 경로 미확인: "
                            + method.subjectKey()));
                    continue;
                }
                if (path.kind() == CallPathKind.UNKNOWN) {
                    partial = true;
                    diagnostics.add(diagnostic("Method Security 호출 Receiver 확인 불가: "
                            + method.subjectKey()));
                    continue;
                }
                Evidence codeEvidence = codeEvidence(context.serviceId(), endpoint, method, path.location());
                additionalEvidence.putIfAbsent(codeEvidence.id(), codeEvidence);
                relations.add(relation(context.serviceId(), endpoint, method,
                        "EXTERNAL_BEAN", codeEvidence.id(), Confidence.UNKNOWN, "UNKNOWN"));
                partial = true;
                diagnostics.add(diagnostic("External Bean Receiver와 Spring Proxy Bean 동일성 미확인: "
                        + method.subjectKey()));
            }

            if (compareUrlMethod(endpoint, endpointRelatedMethods, relations,
                    urlAnalysis, diagnostics)) {
                partial = true;
            }
        }

        if (urlAnalysis.status() == AnalysisStatus.UNKNOWN) {
            partial = true;
            diagnostics.add(diagnostic("URL 정책과 Method Security 비교 불가"));
        } else if (urlAnalysis.status() == AnalysisStatus.PARTIAL) {
            partial = true;
            diagnostics.add(diagnostic("URL 정책 적용 결과 불완전"));
        }

        RelationAggregation aggregation = aggregateRelations(relations, diagnostics);
        return result(aggregation.relations(), partial || aggregation.partial()
                        ? AnalysisStatus.PARTIAL : AnalysisStatus.READY,
                diagnostics, List.copyOf(additionalEvidence.values()));
    }

    @Override
    public Set<String> requiredFactTypes() {
        // 관련 없는 Collector 상태로 분석 전체가 차단되지 않도록 개별 상태 확인
        return Set.of();
    }

    private Applicability applicability(Fact method) {
        // Annotation 선언만으로 집행을 단정하지 않고 Proxy와 보안 인프라 근거까지 요구
        String annotationType = method.attributes().get(MapInBootConstants.FactAttribute.ANNOTATION_TYPE);
        if (!METHOD_ANNOTATIONS.contains(annotationType)) {
            return Applicability.UNKNOWN;
        }
        if (!"true".equalsIgnoreCase(method.attributes().get(SecurityConstants.FactAttribute.PROXY_DETECTED))) {
            return Applicability.UNKNOWN;
        }
        return isBlank(method.attributes().get(MapInBootConstants.FactAttribute.METHOD_SECURITY_INFRASTRUCTURE))
                ? Applicability.UNKNOWN : Applicability.CONFIRMED;
    }

    private UrlAnalysis urlAnalysis(
            AnalysisContext context,
            List<Fact> endpoints,
            List<AdapterDiagnostic> diagnostics
    ) {
        CollectionReport report = context.collectionReport();
        if (!report.statusByAdapter().containsKey(SecurityConstants.AdapterId.SECURITY_CHAIN)) {
            diagnostics.add(diagnostic("SecurityChain 수집 상태 부재로 URL 정책 확인 불가"));
            return new UrlAnalysis(AnalysisStatus.UNKNOWN, Map.of());
        }
        try {
            // URL Chain 판정은 Endpoint Analyzer의 우선순위 계약을 재사용
            AnalysisResult result = new EndpointChainMatchingAnalysisAdapter().analyze(context);
            if (result.status() == AnalysisStatus.UNKNOWN) {
                diagnostics.add(diagnostic("기존 Endpoint·URL 정책 분석 결과 UNKNOWN"));
            }
            Map<String, List<UrlPolicy>> policiesByEndpoint = endpointPolicies(endpoints, result.relations());
            boolean missingPolicy = endpoints.stream()
                    .anyMatch(endpoint -> endpointPoliciesFor(endpoint, policiesByEndpoint).isEmpty());
            AnalysisStatus status = result.status();
            if (missingPolicy && status == AnalysisStatus.READY) {
                status = AnalysisStatus.PARTIAL;
                diagnostics.add(diagnostic("일부 Endpoint의 URL 정책 확인 불가"));
            }
            return new UrlAnalysis(status, policiesByEndpoint);
        } catch (RuntimeException exception) {
            diagnostics.add(diagnostic("기존 Endpoint·URL 정책 분석 실행 실패"));
            return new UrlAnalysis(AnalysisStatus.PARTIAL, Map.of());
        }
    }

    private Map<String, List<UrlPolicy>> endpointPolicies(List<Fact> endpoints, List<Relation> relations) {
        Map<String, Set<String>> chainKeysByEndpoint = new LinkedHashMap<>();
        for (Fact endpoint : endpoints) {
            Set<String> chainKeys = relations.stream()
                    .filter(relation -> relation.type() == EdgeType.MATCHED_BY
                            && endpoint.subjectKey().equals(relation.sourceKey()))
                    .map(relation -> relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY))
                    .filter(value -> !isBlank(value))
                    .collect(Collectors.toCollection(LinkedHashSet::new));
            chainKeysByEndpoint.put(endpoint.subjectKey(), chainKeys);
        }

        Map<String, List<UrlPolicy>> policiesByEndpoint = new LinkedHashMap<>();
        for (Fact endpoint : endpoints) {
            Set<String> chainKeys = chainKeysByEndpoint.getOrDefault(endpoint.subjectKey(), Set.of());
            List<UrlPolicy> policies = relations.stream()
                    .filter(relation -> relation.type() == EdgeType.SECURED_BY
                            && "URL".equals(relation.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE))
                            && Objects.equals(endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER), relation.sourceKey())
                            && chainKeys.contains(relation.attributes().get(MapInBootConstants.FactAttribute.CHAIN_KEY)))
                    .map(relation -> new UrlPolicy(
                            relation.targetKey(),
                            relation.attributes().get(MapInBootConstants.FactAttribute.POLICY_KIND),
                            relation.attributes().get(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY),
                            relation.attributes().get(MapInBootConstants.FactAttribute.AUTHORITY_OPERATOR),
                            relation.evidenceIds()))
                    .distinct()
                    .toList();
            policiesByEndpoint.put(endpoint.subjectKey(), policies);
        }
        return policiesByEndpoint;
    }

    private List<UrlPolicy> endpointPoliciesFor(Fact endpoint, Map<String, List<UrlPolicy>> policiesByEndpoint) {
        return policiesByEndpoint.getOrDefault(endpoint.subjectKey(), List.of());
    }

    private boolean compareUrlMethod(
            Fact endpoint,
            Set<String> endpointRelatedMethods,
            List<Relation> relations,
            UrlAnalysis urlAnalysis,
            List<AdapterDiagnostic> diagnostics
    ) {
        List<UrlPolicy> policies = endpointPoliciesFor(endpoint, urlAnalysis.policiesByEndpoint());
        if (policies.isEmpty()) {
            return urlAnalysis.status() != AnalysisStatus.READY;
        }

        List<Relation> methodRelations = relations.stream()
                .filter(relation -> relation.type() == EdgeType.SECURED_BY
                        && "METHOD".equals(relation.attributes().get(MapInBootConstants.FactAttribute.POLICY_SOURCE))
                        && Objects.equals(endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER), relation.sourceKey()))
                .toList();
        if (methodRelations.isEmpty()) {
            if (endpointRelatedMethods.isEmpty()) {
                return false;
            }
            diagnostics.add(diagnostic("URL 정책 확인, Method 적용 경로 미확인: " + endpoint.subjectKey()));
            return true;
        }
        boolean uncertain = false;
        for (Relation methodRelation : methodRelations) {
            if (methodRelation.confidence() != Confidence.CONFIRMED) {
                uncertain = true;
                continue;
            }
            for (UrlPolicy policy : policies) {
                if (comparePolicy(policy, methodRelation) == PolicyComparison.UNKNOWN) {
                    uncertain = true;
                }
            }
        }
        if (uncertain) {
            diagnostics.add(diagnostic("URL·Method 정책 의미 비교 불가: " + endpoint.subjectKey()));
            return true;
        }
        return false;
    }

    private PolicyComparison comparePolicy(UrlPolicy policy, Relation methodRelation) {
        String expressionKind = methodRelation.attributes().get(MapInBootConstants.FactAttribute.EXPRESSION_KIND);
        Set<String> methodAuthorities = methodAuthorities(methodRelation);
        boolean knownMethodPolicy = expressionKind != null
                && Set.of("SECURED", "ROLES_ALLOWED", "HAS_AUTHORITY", "HAS_ROLE")
                .contains(expressionKind) && !methodAuthorities.isEmpty();
        if (!knownMethodPolicy) {
            return PolicyComparison.UNKNOWN;
        }

        if ("PERMIT_ALL".equals(policy.policyKind()) || "AUTHENTICATED".equals(policy.policyKind())) {
            return methodAuthorities.isEmpty() ? PolicyComparison.MATCH : PolicyComparison.DIFFERENT;
        }
        if (!"AUTHORITY_REQUIRED".equals(policy.policyKind()) || isBlank(policy.requiredAuthority())) {
            return PolicyComparison.UNKNOWN;
        }

        Set<String> urlAuthorities = authorities(policy.requiredAuthority());
        if (urlAuthorities.size() != 1 || methodAuthorities.size() != 1) {
            return PolicyComparison.UNKNOWN;
        }
        return urlAuthorities.equals(methodAuthorities)
                ? PolicyComparison.MATCH : PolicyComparison.DIFFERENT;
    }

    private Set<String> methodAuthorities(Relation methodRelation) {
        Set<String> authorities = authorities(methodRelation.attributes().get(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY));
        if ("HAS_ROLE".equals(methodRelation.attributes().get(MapInBootConstants.FactAttribute.EXPRESSION_KIND))) {
            return authorities.stream()
                    .map(value -> value.startsWith("ROLE_") ? value : "ROLE_" + value)
                    .collect(Collectors.toCollection(LinkedHashSet::new));
        }
        return authorities;
    }

    private Set<String> authorities(String value) {
        if (isBlank(value)) {
            return Set.of();
        }
        return java.util.Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(item -> !item.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private CallPath findCallPath(Fact endpoint, Fact target) {
        HandlerSignature start = HandlerSignature.parse(endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER));
        HandlerSignature expectedTarget = HandlerSignature.parse(target.attributes().get(MapInBootConstants.FactAttribute.HANDLER));
        if (start == null || expectedTarget == null) {
            return CallPath.none();
        }
        String targetClass = target.attributes().get(SecurityConstants.FactAttribute.TARGET_CLASS);
        if (isBlank(targetClass)) {
            targetClass = expectedTarget.className();
        }
        Method targetMethod = resolveMethod(expectedTarget);
        if (targetMethod == null) {
            return CallPath.unknown();
        }
        String targetDescriptor = Type.getMethodDescriptor(targetMethod);
        String startDescriptor = descriptor(start);
        if (isBlank(startDescriptor)) {
            return CallPath.unknown();
        }
        Deque<MethodLocation> pending = new ArrayDeque<>();
        pending.add(new MethodLocation(start.className(), start.methodName(), startDescriptor));
        Set<MethodLocation> visited = new LinkedHashSet<>();
        boolean relatedCall = false;
        boolean confirmedCall = false;
        boolean unconfirmedCall = false;
        boolean selfCall = false;
        boolean unknownCall = false;
        boolean depthLimitReached = false;
        boolean unreadablePath = false;
        String callLocation = null;

        while (!pending.isEmpty()) {
            MethodLocation current = pending.removeFirst();
            if (!visited.add(current) || current.depth() > MAX_CALL_DEPTH) {
                continue;
            }
            List<CallSite> calls = calls(current);
            if (calls == null) {
                unreadablePath = true;
                continue;
            }
            for (CallSite call : calls) {
                String ownerClass = call.owner().replace('/', '.');
                boolean relatedType = sameOrRelatedType(ownerClass, targetClass);
                if (relatedType) {
                    relatedCall = true;
                }
                boolean targetMethodCall = relatedType && call.name().equals(expectedTarget.methodName())
                        && call.descriptor().equals(targetDescriptor);
                if (targetMethodCall) {
                    if (call.opcode() != Opcodes.INVOKEVIRTUAL && call.opcode() != Opcodes.INVOKEINTERFACE) {
                        unknownCall = true;
                        continue;
                    }
                    if (callLocation == null) {
                        callLocation = current.className() + "#" + current.methodName();
                    }
                    if (current.className().equals(targetClass) && call.receiver().kind() == ReceiverKind.THIS) {
                        selfCall = true;
                        continue;
                    }
                    if (call.receiver().kind() != ReceiverKind.FIELD) {
                        unknownCall = true;
                        continue;
                    }
                    boolean beanReference = hasBeanReference(
                            current.className(),
                            targetClass, target.attributes().get(SecurityConstants.FactAttribute.BEAN_NAME),
                            call.receiver().fieldName(), call.receiver().fieldOwner(),
                            call.receiver().fieldDescriptor());
                    if (beanReference) {
                        confirmedCall = true;
                    } else {
                        unconfirmedCall = true;
                    }
                    continue;
                }
                boolean supportedReceiver = call.receiver().kind() == ReceiverKind.FIELD
                        || call.receiver().kind() == ReceiverKind.THIS;
                boolean supportedCall = call.opcode() == Opcodes.INVOKEVIRTUAL
                        || call.opcode() == Opcodes.INVOKEINTERFACE;
                if (!supportedReceiver || !supportedCall) {
                    continue;
                }
                if (current.depth() < MAX_CALL_DEPTH) {
                    pending.addLast(new MethodLocation(ownerClass, call.name(), call.descriptor(), current.depth() + 1));
                } else {
                    depthLimitReached = true;
                }
            }
        }
        CallPathKind kind;
        if (selfCall && !confirmedCall && !unconfirmedCall && !unknownCall) {
            kind = CallPathKind.SELF_INVOCATION;
        } else if (unconfirmedCall && !confirmedCall && !selfCall && !unknownCall) {
            kind = CallPathKind.EXTERNAL_UNCONFIRMED;
        } else if (confirmedCall && !unconfirmedCall && !selfCall && !unknownCall) {
            kind = CallPathKind.EXTERNAL_CONFIRMED;
        } else if (relatedCall || confirmedCall || unconfirmedCall || selfCall || unknownCall) {
            kind = CallPathKind.UNKNOWN;
        } else if (depthLimitReached) {
            kind = CallPathKind.DEPTH_LIMIT;
        } else if (unreadablePath) {
            kind = CallPathKind.UNKNOWN;
        } else {
            kind = CallPathKind.NONE;
        }
        return new CallPath(kind, callLocation, depthLimitReached, unreadablePath);
    }

    private List<CallSite> calls(MethodLocation location) {
        String resource = location.className().replace('.', '/') + ".class";
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        if (loader == null) {
            loader = MethodSecurityAnalysisAdapter.class.getClassLoader();
        }
        try (InputStream input = loader.getResourceAsStream(resource)) {
            if (input == null) {
                return null;
            }
            ClassReader reader = new ClassReader(input);
            List<CallSite> calls = new ArrayList<>();
            reader.accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                  String signature, String[] exceptions) {
                    if (!name.equals(location.methodName()) || !descriptor.equals(location.descriptor())) {
                        return null;
                    }
                    return new MethodVisitor(Opcodes.ASM9) {
                        private final Deque<ReceiverValue> stack = new ArrayDeque<>();
                        private final Map<Integer, ReceiverValue> locals = new LinkedHashMap<>();
                        private final Set<org.objectweb.asm.Label> branchLabels = new LinkedHashSet<>();

                        {
                            locals.put(0, ReceiverValue.thisValue());
                        }

                        @Override
                        public void visitVarInsn(int opcode, int variable) {
                            if (opcode == Opcodes.ALOAD) {
                                stack.push(locals.getOrDefault(variable, ReceiverValue.unknown()));
                            } else if (opcode == Opcodes.ASTORE) {
                                locals.put(variable, pop());
                            } else if (opcode >= Opcodes.ILOAD && opcode <= Opcodes.DLOAD) {
                                stack.push(ReceiverValue.other());
                            } else if (opcode >= Opcodes.ISTORE && opcode <= Opcodes.DSTORE) {
                                pop();
                            }
                        }

                        @Override
                        public void visitFieldInsn(int opcode, String owner, String name,
                                                   String descriptor) {
                            if (opcode == Opcodes.GETFIELD) {
                                ReceiverValue source = pop();
                                if (source.kind() == ReceiverKind.THIS) {
                                    stack.push(ReceiverValue.field(owner, name, descriptor));
                                } else if (source.kind() == ReceiverKind.UNKNOWN) {
                                    stack.push(ReceiverValue.unknown());
                                } else {
                                    stack.push(ReceiverValue.other());
                                }
                            } else if (opcode == Opcodes.GETSTATIC) {
                                stack.push(ReceiverValue.other());
                            } else if (opcode == Opcodes.PUTFIELD) {
                                pop();
                                pop();
                            } else if (opcode == Opcodes.PUTSTATIC) {
                                pop();
                            }
                        }

                        @Override
                        public void visitMethodInsn(int opcode, String owner, String name,
                                                    String descriptor, boolean isInterface) {
                            Type[] arguments = Type.getArgumentTypes(descriptor);
                            for (int index = 0; index < arguments.length; index++) {
                                pop();
                            }
                            ReceiverValue receiver = opcode == Opcodes.INVOKESTATIC
                                    ? ReceiverValue.other() : pop();
                            calls.add(new CallSite(opcode, owner, name, descriptor, receiver));
                            if (Type.getReturnType(descriptor).getSort() != Type.VOID) {
                                stack.push(ReceiverValue.other());
                            }
                        }

                        @Override
                        public void visitInsn(int opcode) {
                            switch (opcode) {
                                case Opcodes.ACONST_NULL, Opcodes.ICONST_M1, Opcodes.ICONST_0,
                                        Opcodes.ICONST_1, Opcodes.ICONST_2, Opcodes.ICONST_3,
                                        Opcodes.ICONST_4, Opcodes.ICONST_5, Opcodes.FCONST_0,
                                        Opcodes.FCONST_1, Opcodes.FCONST_2, Opcodes.LCONST_0,
                                        Opcodes.LCONST_1, Opcodes.DCONST_0, Opcodes.DCONST_1 ->
                                        stack.push(ReceiverValue.other());
                                case Opcodes.POP, Opcodes.POP2 -> pop();
                                case Opcodes.DUP -> {
                                    ReceiverValue value = pop();
                                    stack.push(value);
                                    stack.push(value);
                                }
                                case Opcodes.SWAP -> {
                                    ReceiverValue first = pop();
                                    ReceiverValue second = pop();
                                    stack.push(first);
                                    stack.push(second);
                                }
                                default -> stack.clear();
                            }
                        }

                        @Override
                        public void visitIntInsn(int opcode, int operand) {
                            if (opcode == Opcodes.NEWARRAY) {
                                pop();
                            }
                            stack.push(ReceiverValue.other());
                        }

                        @Override
                        public void visitTypeInsn(int opcode, String type) {
                            if (opcode == Opcodes.CHECKCAST) {
                                ReceiverValue value = pop();
                                stack.push(value);
                            } else if (opcode == Opcodes.ANEWARRAY) {
                                pop();
                                stack.push(ReceiverValue.other());
                            } else {
                                stack.push(ReceiverValue.other());
                            }
                        }

                        @Override
                        public void visitLdcInsn(Object value) {
                            stack.push(ReceiverValue.other());
                        }

                        @Override
                        public void visitJumpInsn(int opcode, org.objectweb.asm.Label label) {
                            branchLabels.add(label);
                            stack.clear();
                            locals.clear();
                        }

                        @Override
                        public void visitLookupSwitchInsn(
                                org.objectweb.asm.Label defaultHandler, int[] keys,
                                org.objectweb.asm.Label[] labels) {
                            branchLabels.add(defaultHandler);
                            branchLabels.addAll(java.util.Arrays.asList(labels));
                            stack.clear();
                            locals.clear();
                        }

                        @Override
                        public void visitTableSwitchInsn(
                                int min, int max, org.objectweb.asm.Label defaultHandler,
                                org.objectweb.asm.Label... labels) {
                            branchLabels.add(defaultHandler);
                            branchLabels.addAll(java.util.Arrays.asList(labels));
                            stack.clear();
                            locals.clear();
                        }

                        @Override
                        public void visitLabel(org.objectweb.asm.Label label) {
                            if (branchLabels.remove(label)) {
                                stack.clear();
                                locals.clear();
                            }
                        }

                        @Override
                        public void visitTryCatchBlock(
                                org.objectweb.asm.Label start, org.objectweb.asm.Label end,
                                org.objectweb.asm.Label handler, String type) {
                            branchLabels.add(handler);
                        }

                        @Override
                        public void visitMultiANewArrayInsn(String descriptor, int dimensions) {
                            for (int index = 0; index < dimensions; index++) {
                                pop();
                            }
                            stack.push(ReceiverValue.other());
                        }

                        private ReceiverValue pop() {
                            return stack.isEmpty() ? ReceiverValue.unknown() : stack.pop();
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            return calls;
        } catch (IOException | RuntimeException exception) {
            return null;
        }
    }

    private boolean sameOrRelatedType(String ownerClass, String targetClass) {
        if (ownerClass.equals(targetClass)) {
            return true;
        }
        try {
            Class<?> owner = Class.forName(ownerClass, false, classLoader());
            Class<?> target = Class.forName(targetClass, false, classLoader());
            return owner.isAssignableFrom(target) || target.isAssignableFrom(owner);
        } catch (ClassNotFoundException | LinkageError | SecurityException exception) {
            return false;
        }
    }

    private boolean hasBeanReference(
            String sourceClass,
            String targetClass,
            String beanName,
            String receiverFieldName,
            String receiverFieldOwner,
            String receiverFieldDescriptor
    ) {
        if (isBlank(beanName) || isBlank(receiverFieldName) || isBlank(receiverFieldOwner)
                || isBlank(receiverFieldDescriptor)) {
            return false;
        }
        boolean beanNameMatchesField = beanName.equals(receiverFieldName);
        try {
            Class<?> source = Class.forName(sourceClass, false, classLoader());
            Class<?> target = Class.forName(targetClass, false, classLoader());
            Class<?> fieldOwner = Class.forName(receiverFieldOwner.replace('/', '.'), false, classLoader());
            if (!fieldOwner.isAssignableFrom(source)) {
                return false;
            }
            java.lang.reflect.Field field = findField(fieldOwner, receiverFieldName);
            if (field == null || !relatedTypes(field.getType(), target)
                    || !Type.getDescriptor(field.getType()).equals(receiverFieldDescriptor)
                    || !field.getDeclaringClass().isAssignableFrom(fieldOwner)) {
                return false;
            }
            return constructorAssignsParameter(source, field,
                    beanName, beanNameMatchesField);
        } catch (ClassNotFoundException | LinkageError | SecurityException exception) {
            return false;
        }
    }

    private java.lang.reflect.Field findField(Class<?> source, String name) {
        Class<?> current = source;
        while (current != null && current != Object.class) {
            try {
                return current.getDeclaredField(name);
            } catch (NoSuchFieldException exception) {
                current = current.getSuperclass();
            }
        }
        return null;
    }

    // 제한된 생성자 주입 패턴만 Bean Receiver 근거로 인정
    private boolean constructorAssignsParameter(
            Class<?> source, java.lang.reflect.Field field,
            String beanName, boolean fieldNameMatchesBeanName) {
        Constructor<?> constructor = injectionConstructor(source);
        if (constructor == null) {
            return false;
        }
        String resource = source.getName().replace('.', '/') + ".class";
        ClassLoader loader = classLoader();
        try (InputStream input = loader.getResourceAsStream(resource)) {
            if (input == null) {
                return false;
            }
            String fieldDescriptor = Type.getDescriptor(field.getType());
            String fieldOwner = field.getDeclaringClass().getName().replace('.', '/');
            String sourceOwner = source.getName().replace('.', '/');
            String constructorDescriptor = Type.getConstructorDescriptor(constructor);
            Annotation[][] qualifiersByParameter = constructor.getParameterAnnotations();
            boolean[] assigned = {false};
            boolean[] branchSeen = {false};
            new ClassReader(input).accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                  String signature, String[] exceptions) {
                    if (!"<init>".equals(name) || !constructorDescriptor.equals(descriptor)) {
                        return null;
                    }
                    Type[] arguments = Type.getArgumentTypes(descriptor);
                    return new MethodVisitor(Opcodes.ASM9) {
                        private int lastParameter = -1;
                        private boolean thisReceiver;

                        @Override
                        public void visitVarInsn(int opcode, int variable) {
                            if (opcode != Opcodes.ALOAD) {
                                thisReceiver = false;
                                lastParameter = -1;
                            } else if (variable == 0) {
                                thisReceiver = true;
                                lastParameter = -1;
                            } else {
                                lastParameter = parameterIndex(arguments, variable, fieldDescriptor) >= 0
                                        ? variable : -1;
                                if (lastParameter < 0) {
                                    thisReceiver = false;
                                }
                            }
                        }

                        @Override
                        public void visitTypeInsn(int opcode, String type) {
                            lastParameter = -1;
                        }

                        @Override
                        public void visitMethodInsn(int opcode, String owner, String name,
                                                    String descriptor, boolean isInterface) {
                            lastParameter = -1;
                        }

                        @Override
                        public void visitFieldInsn(int opcode, String owner, String name,
                                                   String descriptor) {
                            if (opcode == Opcodes.PUTFIELD && field.getName().equals(name)
                                    && (fieldOwner.equals(owner) || sourceOwner.equals(owner))
                                    && fieldDescriptor.equals(descriptor) && thisReceiver && lastParameter >= 0) {
                                int parameterIndex = parameterIndex(arguments, lastParameter, fieldDescriptor);
                                if (parameterIndex >= 0
                                        && (hasBeanQualifier(qualifiersByParameter[parameterIndex], beanName)
                                        || (fieldNameMatchesBeanName
                                        && !hasQualifierAnnotation(qualifiersByParameter[parameterIndex])))) {
                                    assigned[0] = true;
                                }
                            }
                            thisReceiver = false;
                            lastParameter = -1;
                        }

                        @Override
                        public void visitInsn(int opcode) {
                            if (opcode != Opcodes.NOP) {
                                thisReceiver = false;
                                lastParameter = -1;
                            }
                        }

                        @Override
                        public void visitJumpInsn(int opcode, org.objectweb.asm.Label label) {
                            branchSeen[0] = true;
                            thisReceiver = false;
                            lastParameter = -1;
                        }

                        @Override
                        public void visitLookupSwitchInsn(
                                org.objectweb.asm.Label defaultHandler, int[] keys,
                                org.objectweb.asm.Label[] labels) {
                            branchSeen[0] = true;
                            thisReceiver = false;
                            lastParameter = -1;
                        }

                        @Override
                        public void visitTableSwitchInsn(
                                int min, int max, org.objectweb.asm.Label defaultHandler,
                                org.objectweb.asm.Label... labels) {
                            branchSeen[0] = true;
                            thisReceiver = false;
                            lastParameter = -1;
                        }

                        @Override
                        public void visitTryCatchBlock(
                                org.objectweb.asm.Label start, org.objectweb.asm.Label end,
                                org.objectweb.asm.Label handler, String type) {
                            branchSeen[0] = true;
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            return assigned[0] && !branchSeen[0] && !hasNonConstructorFieldWrite(source, field);
        } catch (IOException | RuntimeException exception) {
            return false;
        }
    }

    private boolean hasNonConstructorFieldWrite(Class<?> source, java.lang.reflect.Field field) {
        String fieldDescriptor = Type.getDescriptor(field.getType());
        ClassLoader loader = classLoader();
        for (Class<?> current = source; current != null && current != Object.class;
             current = current.getSuperclass()) {
            String resource = current.getName().replace('.', '/') + ".class";
            try (InputStream input = loader.getResourceAsStream(resource)) {
                if (input == null) {
                    return true;
                }
                boolean[] written = {false};
                new ClassReader(input).accept(new ClassVisitor(Opcodes.ASM9) {
                    @Override
                    public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                     String signature, String[] exceptions) {
                        if ("<init>".equals(name) || "<clinit>".equals(name)) {
                            return null;
                        }
                        return new MethodVisitor(Opcodes.ASM9) {
                            @Override
                            public void visitFieldInsn(int opcode, String owner, String name,
                                                       String descriptor) {
                                if (opcode != Opcodes.PUTFIELD || !field.getName().equals(name)
                                        || !fieldDescriptor.equals(descriptor)) {
                                    return;
                                }
                                try {
                                    Class<?> referenceOwner = Class.forName(
                                            owner.replace('/', '.'), false, loader);
                                    if (field.equals(findField(referenceOwner, name))) {
                                        written[0] = true;
                                    }
                                } catch (ClassNotFoundException | LinkageError | SecurityException exception) {
                                    written[0] = true;
                                }
                            }
                        };
                    }
                }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                if (written[0]) {
                    return true;
                }
            } catch (IOException | RuntimeException exception) {
                return true;
            }
        }
        return false;
    }

    private Constructor<?> injectionConstructor(Class<?> source) {
        Constructor<?>[] constructors = source.getDeclaredConstructors();
        List<Constructor<?>> autowired = java.util.Arrays.stream(constructors)
                .filter(candidate -> candidate.isAnnotationPresent(Autowired.class))
                .toList();
        if (autowired.size() == 1 && autowired.get(0).getAnnotation(Autowired.class).required()) {
            return autowired.get(0);
        }
        return autowired.isEmpty() && constructors.length == 1 ? constructors[0] : null;
    }

    private boolean hasBeanQualifier(Annotation[] annotations, String beanName) {
        for (Annotation annotation : annotations) {
            if (annotation instanceof Qualifier qualifier && beanName.equals(qualifier.value())) {
                return true;
            }
        }
        return false;
    }

    private boolean hasQualifierAnnotation(Annotation[] annotations) {
        for (Annotation annotation : annotations) {
            if (annotation instanceof Qualifier || annotation.annotationType().isAnnotationPresent(Qualifier.class)) {
                return true;
            }
        }
        return false;
    }

    private int parameterIndex(Type[] arguments, int variable, String fieldDescriptor) {
        int local = 1;
        for (int index = 0; index < arguments.length; index++) {
            Type argument = arguments[index];
            if (local == variable) {
                return fieldDescriptor.equals(argument.getDescriptor()) ? index : -1;
            }
            local += argument.getSize();
        }
        return -1;
    }

    private boolean relatedTypes(Class<?> first, Class<?> second) {
        return first.equals(second) || first.isAssignableFrom(second) || second.isAssignableFrom(first);
    }

    private Method resolveMethod(HandlerSignature signature) {
        try {
            Class<?> type = Class.forName(signature.className(), false, classLoader());
            Class<?>[] parameterTypes = signature.parameterTypes().stream()
                    .map(this::resolveType)
                    .toArray(Class<?>[]::new);
            for (Method method : type.getMethods()) {
                if (method.getName().equals(signature.methodName())
                        && java.util.Arrays.equals(method.getParameterTypes(), parameterTypes)) {
                    return method;
                }
            }
        } catch (ClassNotFoundException | LinkageError | IllegalArgumentException | SecurityException exception) {
            return null;
        }
        return null;
    }

    private Class<?> resolveType(String name) {
        try {
            return switch (name) {
                case "boolean" -> boolean.class;
                case "byte" -> byte.class;
                case "char" -> char.class;
                case "short" -> short.class;
                case "int" -> int.class;
                case "long" -> long.class;
                case "float" -> float.class;
                case "double" -> double.class;
                case "void" -> void.class;
                default -> Class.forName(name, false, classLoader());
            };
        } catch (ClassNotFoundException exception) {
            throw new IllegalArgumentException("Type 해석 실패: " + name, exception);
        }
    }

    private String descriptor(HandlerSignature signature) {
        Method method = resolveMethod(signature);
        return method == null ? "" : Type.getMethodDescriptor(method);
    }

    private Relation relation(String serviceId, Fact endpoint, Fact method,
                              String invocationKind, String codeEvidenceId) {
        return relation(serviceId, endpoint, method, invocationKind, codeEvidenceId,
                Confidence.CONFIRMED, "CONFIRMED");
    }

    private Relation relation(String serviceId, Fact endpoint, Fact method,
                              String invocationKind, String codeEvidenceId,
                              Confidence confidence, String proxyApplicability) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.RelationAttribute.SECURITY_KIND, MapInBootConstants.RelationSecurityKind.AUTHORIZATION);
        attributes.put(MapInBootConstants.FactAttribute.POLICY_SOURCE, "METHOD");
        attributes.put(MapInBootConstants.FactAttribute.ANNOTATION_TYPE, method.attributes().get(MapInBootConstants.FactAttribute.ANNOTATION_TYPE));
        attributes.put(SecurityConstants.RelationAttribute.INVOCATION_KIND, invocationKind);
        attributes.put(SecurityConstants.RelationAttribute.PROXY_APPLICABILITY, proxyApplicability);
        if (method.attributes().get(MapInBootConstants.FactAttribute.EXPRESSION_KIND) != null) {
            attributes.put(MapInBootConstants.FactAttribute.EXPRESSION_KIND, method.attributes().get(MapInBootConstants.FactAttribute.EXPRESSION_KIND));
        }
        if (method.attributes().get(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY) != null) {
            attributes.put(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY, method.attributes().get(MapInBootConstants.FactAttribute.REQUIRED_AUTHORITY));
        }
        if (method.attributes().get(MapInBootConstants.FactAttribute.METHOD_SECURITY_INFRASTRUCTURE) != null) {
            attributes.put(MapInBootConstants.FactAttribute.METHOD_SECURITY_INFRASTRUCTURE, method.attributes().get(MapInBootConstants.FactAttribute.METHOD_SECURITY_INFRASTRUCTURE));
        }
        String sourceKey = endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER);
        String sourceId = idGenerator.generate(serviceId, NodeType.HANDLER, sourceKey);
        String targetId = idGenerator.generate(serviceId, NodeType.AUTHORIZATION, method.subjectKey());
        Map<String, String> identity = Map.of(MapInBootConstants.RelationAttribute.SECURITY_KIND, MapInBootConstants.RelationSecurityKind.AUTHORIZATION, MapInBootConstants.FactAttribute.POLICY_SOURCE, "METHOD");
        String id = idGenerator.generateEdge(sourceId, targetId, EdgeType.SECURED_BY, identity);
        Set<String> evidenceIds = new TreeSet<>();
        evidenceIds.addAll(endpoint.evidenceIds());
        evidenceIds.addAll(method.evidenceIds());
        if (codeEvidenceId != null) {
            evidenceIds.add(codeEvidenceId);
        }
        return new Relation(id, sourceKey, method.subjectKey(), EdgeType.SECURED_BY,
                attributes, confidence, List.copyOf(evidenceIds));
    }

    private Evidence codeEvidence(String serviceId, Fact endpoint, Fact method, String location) {
        String key = "evidence|call|" + endpoint.subjectKey() + "|" + method.subjectKey();
        String id = idGenerator.generate(serviceId, NodeType.AUTHORIZATION, key);
        return new Evidence(id, EvidenceSource.CODE_PATTERN, location,
                "Endpoint Handler 호출 명령·Bean 이름·Method Security Fact 일치; Receiver 런타임 Bean 동일성 미확인");
    }

    private Evidence selfInvocationEvidence(String serviceId, Fact endpoint, Fact method, String location) {
        String key = "evidence|self-invocation|" + endpoint.subjectKey() + "|" + method.subjectKey();
        String id = idGenerator.generate(serviceId, NodeType.AUTHORIZATION, key);
        return new Evidence(id, EvidenceSource.CODE_PATTERN,
                endpoint.attributes().get(MapInBootConstants.FactAttribute.HANDLER) + " [호출 위치 " + location + "] -> "
                        + method.attributes().get(MapInBootConstants.FactAttribute.HANDLER),
                "Endpoint Handler에서 대상 Method Security 메서드로의 this 호출 확인; Proxy 보호 미적용 경로");
    }

    private RelationAggregation aggregateRelations(
            List<Relation> relations, List<AdapterDiagnostic> diagnostics) {
        Map<String, Relation> byId = new TreeMap<>();
        Set<String> conflictingIds = new LinkedHashSet<>();
        boolean partial = false;
        for (Relation relation : relations) {
            if (conflictingIds.contains(relation.id())) {
                continue;
            }
            Relation existing = byId.get(relation.id());
            if (existing == null) {
                byId.put(relation.id(), relation);
                continue;
            }
            if (!sameStructure(existing, relation)) {
                partial = true;
                diagnostics.add(diagnostic("Method SECURED_BY 구조 불일치로 병합 불가: " + relation.id()));
                conflictingIds.add(relation.id());
                byId.remove(relation.id());
                continue;
            }
            Set<String> evidenceIds = new TreeSet<>(existing.evidenceIds());
            evidenceIds.addAll(relation.evidenceIds());
            byId.put(relation.id(), new Relation(existing.id(), existing.sourceKey(), existing.targetKey(),
                    existing.type(), existing.attributes(), existing.confidence(), List.copyOf(evidenceIds)));
        }
        return new RelationAggregation(List.copyOf(byId.values()), partial);
    }

    private boolean sameStructure(Relation first, Relation second) {
        return first.sourceKey().equals(second.sourceKey())
                && first.targetKey().equals(second.targetKey())
                && first.type() == second.type()
                && first.attributes().equals(second.attributes())
                && first.confidence() == second.confidence();
    }

    private AnalysisResult unknown(String summary) {
        return result(List.of(), AnalysisStatus.UNKNOWN, List.of(diagnostic(summary)));
    }

    private AnalysisResult result(List<Relation> relations, AnalysisStatus status,
                                 List<AdapterDiagnostic> diagnostics) {
        return result(relations, status, diagnostics, List.of());
    }

    private AnalysisResult result(List<Relation> relations, AnalysisStatus status,
                                 List<AdapterDiagnostic> diagnostics, List<Evidence> evidence) {
        return new AnalysisResult(id(), relations, evidence, status, diagnostics);
    }

    private AdapterDiagnostic diagnostic(String summary) {
        return new AdapterDiagnostic(id(), ErrorCode.INVALID_STATE, summary);
    }

    private ClassLoader classLoader() {
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        return loader == null ? MethodSecurityAnalysisAdapter.class.getClassLoader() : loader;
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private enum Applicability {
        CONFIRMED,
        UNKNOWN
    }

    private enum PolicyComparison {
        MATCH,
        DIFFERENT,
        UNKNOWN
    }

    private record UrlAnalysis(AnalysisStatus status, Map<String, List<UrlPolicy>> policiesByEndpoint) {
    }

    private record UrlPolicy(
            String targetKey,
            String policyKind,
            String requiredAuthority,
            String authorityOperator,
            List<String> evidenceIds
    ) {
    }

    private record MethodLocation(String className, String methodName, String descriptor, int depth) {
        private MethodLocation(String className, String methodName, String descriptor) {
            this(className, methodName, descriptor, 0);
        }
    }

    private record CallSite(
            int opcode,
            String owner,
            String name,
            String descriptor,
            ReceiverValue receiver
    ) {
    }

    private record ReceiverValue(ReceiverKind kind, String fieldOwner, String fieldName, String fieldDescriptor) {
        private static ReceiverValue thisValue() {
            return new ReceiverValue(ReceiverKind.THIS, null, null, null);
        }

        private static ReceiverValue field(String owner, String name, String descriptor) {
            return new ReceiverValue(ReceiverKind.FIELD, owner, name, descriptor);
        }

        private static ReceiverValue other() {
            return new ReceiverValue(ReceiverKind.OTHER, null, null, null);
        }

        private static ReceiverValue unknown() {
            return new ReceiverValue(ReceiverKind.UNKNOWN, null, null, null);
        }
    }

    private enum ReceiverKind {
        THIS,
        FIELD,
        OTHER,
        UNKNOWN
    }

    private record CallPath(
            CallPathKind kind,
            String location,
            boolean depthLimitReached,
            boolean unreadablePath
    ) {
        private static CallPath none() {
            return new CallPath(CallPathKind.NONE, null, false, false);
        }

        private static CallPath unknown() {
            return new CallPath(CallPathKind.UNKNOWN, null, false, false);
        }
    }

    private enum CallPathKind {
        NONE,
        EXTERNAL_CONFIRMED,
        EXTERNAL_UNCONFIRMED,
        SELF_INVOCATION,
        DEPTH_LIMIT,
        UNKNOWN
    }

    private record RelationAggregation(List<Relation> relations, boolean partial) {
    }
}
