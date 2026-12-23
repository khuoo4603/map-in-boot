package com.mapinboot.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.mapinboot.core.analysis.AnalysisProvider;
import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisReport;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.common.status.Confidence;
import com.mapinboot.core.common.status.EvidenceSource;
import com.mapinboot.core.common.type.EdgeType;
import com.mapinboot.core.evidence.Evidence;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.core.evidence.Relation;
import com.mapinboot.core.graph.GraphBuilder;
import com.mapinboot.core.graph.model.SecurityGraph;
import com.mapinboot.security.analyzer.EndpointChainMatchingAnalysisAdapter;
import com.mapinboot.security.analyzer.MethodSecurityAnalysisAdapter;
import com.mapinboot.security.collector.MethodSecurityCollectorAdapter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

class MethodSecurityAnalysisAdapterTest {

    @Test
    void connectsDirectEndpointHandlerOnlyWhenAdvisorAndProxyAreConfirmed() {
        Fact endpoint = endpoint("direct", DirectController.class, "direct", "GET", "/direct");
        Fact method = method("direct-method", DirectController.class, "direct", "PRE_AUTHORIZE", true, "preAuthorizeAdvisor");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertEquals(1, report.relations().size());
        assertEquals(EdgeType.SECURED_BY, report.relations().get(0).type());
        assertEquals(endpoint.attributes().get("handler"), report.relations().get(0).sourceKey());
        assertEquals(method.subjectKey(), report.relations().get(0).targetKey());
        assertEquals(Confidence.CONFIRMED, report.relations().get(0).confidence());
        assertEquals("DIRECT_HANDLER", report.relations().get(0).attributes().get("invocationKind"));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void doesNotConfirmDirectlyConstructedServiceOrSimilarName() {
        Fact endpoint = endpoint("service", ServiceController.class, "load", "GET", "/service");
        Fact method = method("service-method", GuardedService.class, "find", "PRE_AUTHORIZE", true,
                "preAuthorizeAdvisor", null, "guardedService");
        Fact unrelated = method("unrelated", OtherService.class, "find", "PRE_AUTHORIZE", true, "preAuthorizeAdvisor");

        AnalysisReport report = execute(List.of(endpoint, method, unrelated), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().isEmpty());
        assertFalse(report.relations().stream().anyMatch(relation -> relation.targetKey().equals(unrelated.subjectKey())));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("Spring 관리 Proxy Bean")));
    }

    @Test
    void marksCalledMethodWithUnknownProxyAsPartialWithoutCreatingProtectionRelation() {
        Fact endpoint = endpoint("unknown-proxy", ServiceController.class, "load", "GET", "/unknown-proxy");
        Fact method = method("unknown-proxy-method", GuardedService.class, "find",
                "PRE_AUTHORIZE", false, null, null, "guardedService");
        Fact chain = chain("unknown-proxy");
        Fact policy = policy("PERMIT_ALL", chain);

        AnalysisReport report = executeWithUrl(List.of(endpoint, method, chain, policy));

        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("Advisor") || diagnostic.summary().contains("Proxy")));
    }

    @Test
    void preservesSpringProxyCallAsUnknownWithoutRuntimeReceiverIdentity() {
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext(SpringConfiguration.class)) {
            CollectionResult collected = new MethodSecurityCollectorAdapter().collect(
                    new CollectionContext(context, "account", "instance"));
            Fact method = collected.facts().stream()
                    .filter(fact -> fact.attributes().get("handler").endsWith("SpringGuardedService#find(java.lang.String)"))
                    .findFirst()
                    .orElseThrow();
            Fact endpoint = endpoint("spring-service", SpringController.class, "load", "GET", "/spring-service");

            SpringController controller = context.getBean(SpringController.class);
            SpringGuardedService guardedService = context.getBean(SpringGuardedService.class);
            DirectProtectedHandler directHandler = context.getBean(DirectProtectedHandler.class);
            SecurityContextHolder.clearContext();
            try {
                SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                        "customer", "n/a", List.of(new SimpleGrantedAuthority("ROLE_CUSTOMER"))));
                assertThrows(AccessDeniedException.class, () -> controller.load("blocked"));
                assertThrows(AccessDeniedException.class, () -> directHandler.handle("blocked"));
                SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                        "staff", "n/a", List.of(new SimpleGrantedAuthority("ROLE_STAFF"))));
                assertEquals("allowed", controller.load("allowed"));
                assertEquals("allowed", directHandler.handle("allowed"));
            } finally {
                SecurityContextHolder.clearContext();
            }
            assertEquals("self", guardedService.viaSelf("self"));

            AnalysisReport report = executeCollected(endpoint, method, collected);

            Relation methodRelation = report.relations().stream()
                    .filter(relation -> method.subjectKey().equals(relation.targetKey()))
                    .filter(relation -> "EXTERNAL_BEAN".equals(relation.attributes().get("invocationKind")))
                    .findFirst()
                    .orElseThrow();
            assertEquals(Confidence.UNKNOWN, methodRelation.confidence());
            assertEquals("UNKNOWN", methodRelation.attributes().get("proxyApplicability"));
            assertTrue(report.relations().stream().flatMap(relation -> relation.evidenceIds().stream())
                    .anyMatch(id -> collected.evidence().stream().anyMatch(evidence -> evidence.id().equals(id))));
            SecurityGraph graph = new GraphBuilder().build("account", report);
            assertTrue(graph.edges().stream().anyMatch(edge -> edge.type() == EdgeType.SECURED_BY));

            Fact directMethod = collected.facts().stream()
                    .filter(fact -> fact.attributes().get("handler")
                            .endsWith("DirectProtectedHandler#handle(java.lang.String)"))
                    .findFirst()
                    .orElseThrow();
            Fact directEndpoint = endpoint("direct-protected", DirectProtectedHandler.class,
                    "handle", "GET", "/direct-protected");
            AnalysisReport directReport = executeCollected(directEndpoint, directMethod, collected);
            assertEquals("DIRECT_HANDLER", directReport.relations().stream()
                    .filter(relation -> directMethod.subjectKey().equals(relation.targetKey()))
                    .findFirst().orElseThrow().attributes().get("invocationKind"));
        }
    }

    @Test
    void doesNotConfirmAConstructorPatternWithoutReceiverBeanIdentity() {
        Fact endpoint = endpoint("ordinary-receiver", OrdinaryController.class, "load", "GET", "/ordinary-receiver");
        Fact method = method("ordinary-receiver-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        Fact chain = chain("ordinary-receiver");
        Fact policy = policy("PERMIT_ALL", chain);

        AnalysisReport report = executeWithUrl(List.of(endpoint, method, chain, policy));

        Relation methodRelation = report.relations().stream()
                .filter(relation -> "METHOD".equals(relation.attributes().get("policySource")))
                .findFirst()
                .orElseThrow();
        assertEquals(Confidence.UNKNOWN, methodRelation.confidence());
        assertEquals("UNKNOWN", methodRelation.attributes().get("proxyApplicability"));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void connectsQualifiedReceiverWhenFieldNameDiffersFromBeanName() {
        Fact endpoint = endpoint("qualified-receiver", QualifiedController.class, "load", "GET", "/qualified-receiver");
        Fact method = method("qualified-receiver-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        Relation methodRelation = report.relations().stream()
                .filter(relation -> relation.targetKey().equals(method.subjectKey()))
                .filter(relation -> "METHOD".equals(relation.attributes().get("policySource")))
                .findFirst()
                .orElseThrow();
        assertEquals("EXTERNAL_BEAN", methodRelation.attributes().get("invocationKind"));
        assertEquals(Confidence.UNKNOWN, methodRelation.confidence());
        assertEquals("UNKNOWN", methodRelation.attributes().get("proxyApplicability"));
    }

    @Test
    void doesNotInferDifferentBeanFromReceiverTypeWithoutQualifier() {
        Fact endpoint = endpoint("unqualified-receiver", UnqualifiedController.class, "load", "GET", "/unqualified");
        Fact method = method("unqualified-receiver-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("Spring 관리 Proxy Bean")));
    }

    @Test
    void selectsOnlyBeanNamedByQualifierWhenCandidatesShareType() {
        Fact endpoint = endpoint("qualified-candidates", QualifiedController.class, "load", "GET", "/qualified-candidates");
        Fact selected = method("qualified-candidate", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        Fact other = method("other-candidate", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "anotherGuardedService");

        AnalysisReport report = execute(List.of(endpoint, selected, other), AnalysisStatus.READY, AnalysisStatus.READY);

        assertEquals(List.of(selected.subjectKey()), report.relations().stream()
                .filter(relation -> "METHOD".equals(relation.attributes().get("policySource")))
                .map(Relation::targetKey)
                .toList());
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void doesNotLetMatchingFieldNameOverrideExplicitQualifier() {
        Fact endpoint = endpoint("conflicting-qualifier", ConflictingQualifierController.class,
                "load", "GET", "/conflicting-qualifier");
        Fact fieldNamedBean = method("field-named-bean", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        Fact qualifiedBean = method("qualified-bean", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "otherSpringGuardedService");

        AnalysisReport report = execute(List.of(endpoint, fieldNamedBean, qualifiedBean),
                AnalysisStatus.READY, AnalysisStatus.READY);

        assertEquals(List.of(qualifiedBean.subjectKey()), report.relations().stream()
                .filter(relation -> "METHOD".equals(relation.attributes().get("policySource")))
                .map(Relation::targetKey)
                .toList());
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void doesNotUseFieldNameFallbackForUnsupportedMetaQualifier() {
        Fact endpoint = endpoint("meta-qualifier", MetaQualifierController.class, "load", "GET", "/meta-qualifier");
        Fact fieldNamedBean = method("meta-field-named-bean", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        Fact qualifiedBean = method("meta-qualified-bean", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "otherSpringGuardedService");
        AnalysisReport report = execute(List.of(endpoint, fieldNamedBean, qualifiedBean),
                AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void doesNotAttributeNestedFieldFromAnotherHandlerInstance() {
        Fact endpoint = endpoint("peer-field", PeerReceiverController.class, "load", "GET", "/peer-field");
        Fact method = method("peer-field-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void ignoresAssignmentInConstructorSpringDoesNotSelect() {
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.registerBean(UnusedConstructorController.class);
            context.refresh();
            assertFalse(context.getBean(UnusedConstructorController.class).hasService());
        }

        Fact endpoint = endpoint("unused-constructor", UnusedConstructorController.class,
                "load", "GET", "/unused-constructor");
        Fact method = method("unused-constructor-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void ignoresMatchingAssignmentToAnotherFieldOwner() {
        Fact endpoint = endpoint("other-field-owner", OtherFieldOwnerController.class,
                "load", "GET", "/other-field-owner");
        Fact method = method("other-field-owner-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void resolvesQualifiedConstructorParameterAfterWideSlots() {
        Fact endpoint = endpoint("wide-constructor", WideConstructorController.class,
                "load", "GET", "/wide-constructor");
        Fact method = method("wide-constructor-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        List<Relation> relations = report.relations().stream()
                .filter(relation -> "METHOD".equals(relation.attributes().get("policySource")))
                .toList();
        assertEquals(List.of(method.subjectKey()), relations.stream().map(Relation::targetKey).toList());
        assertEquals(Confidence.UNKNOWN, relations.get(0).confidence());
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void doesNotTreatConditionalConstructorAssignmentAsStableReceiver() {
        Fact endpoint = endpoint("conditional-constructor", ConditionalConstructorController.class,
                "load", "GET", "/conditional-constructor");
        Fact method = method("conditional-constructor-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void doesNotTreatSetterReassignedConstructorFieldAsStableReceiver() {
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.registerBean("springGuardedService", SpringGuardedService.class);
            context.registerBean("otherSpringGuardedService", SpringGuardedService.class);
            context.registerBean(SetterReassignedController.class);
            context.refresh();
            SetterReassignedController controller = context.getBean(SetterReassignedController.class);
            assertSame(context.getBean("otherSpringGuardedService"), controller.service());
        }

        Fact endpoint = endpoint("setter-reassigned", SetterReassignedController.class,
                "load", "GET", "/setter-reassigned");
        Fact method = method("setter-reassigned-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void resolvesShadowedFieldByItsBytecodeOwner() {
        Fact endpoint = endpoint("shadowed-field", ShadowedFieldController.class,
                "load", "GET", "/shadowed-field");
        Fact base = method("base-shadowed-field", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "baseSpringGuardedService");
        Fact shadow = method("derived-shadowed-field", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        AnalysisReport report = execute(List.of(endpoint, base, shadow), AnalysisStatus.READY, AnalysisStatus.READY);

        assertEquals(List.of(shadow.subjectKey()), report.relations().stream()
                .filter(relation -> "METHOD".equals(relation.attributes().get("policySource")))
                .map(Relation::targetKey)
                .toList());
    }

    @Test
    void leavesInheritedFieldHandoffUnconfirmed() {
        Fact endpoint = endpoint("inherited-field", InheritedFieldController.class,
                "load", "GET", "/inherited-field");
        Fact method = method("inherited-field-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void doesNotAttributeConditionalReceiverToOneBeanCandidate() {
        Fact endpoint = endpoint("conditional-receiver", ConditionalReceiverController.class,
                "load", "GET", "/conditional-receiver");
        Fact selected = method("conditional-selected", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        Fact other = method("conditional-other", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "otherSpringGuardedService");
        AnalysisReport report = execute(List.of(endpoint, selected, other),
                AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void doesNotAttributeSwitchReceiverToOneBeanCandidate() {
        Fact endpoint = endpoint("switch-receiver", SwitchReceiverController.class,
                "load", "GET", "/switch-receiver");
        Fact selected = method("switch-selected", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        Fact other = method("switch-other", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "otherSpringGuardedService");
        AnalysisReport report = execute(List.of(endpoint, selected, other),
                AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void followsInterfaceReceiverToImplementationMethod() {
        Fact endpoint = endpoint("interface-receiver", InterfaceController.class, "load", "GET", "/interface-receiver");
        Fact method = method("interface-receiver-method", InterfaceGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "interfaceGuardedService");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        Relation methodRelation = report.relations().stream()
                .filter(relation -> relation.targetKey().equals(method.subjectKey()))
                .findFirst()
                .orElseThrow();
        assertEquals("EXTERNAL_BEAN", methodRelation.attributes().get("invocationKind"));
        assertEquals(Confidence.UNKNOWN, methodRelation.confidence());
    }

    @Test
    void followsSupportedIntermediateServiceCallsWithinDepthLimit() {
        Fact endpoint = endpoint("intermediate", IntermediateController.class, "load", "GET", "/intermediate");
        Fact method = method("intermediate-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        Relation methodRelation = report.relations().stream()
                .filter(relation -> relation.targetKey().equals(method.subjectKey()))
                .findFirst()
                .orElseThrow();
        assertTrue(report.evidence().stream().anyMatch(evidence ->
                methodRelation.evidenceIds().contains(evidence.id())
                        && evidence.source() == EvidenceSource.CODE_PATTERN
                        && evidence.location().contains("IntermediateSecond#load")));
    }

    @Test
    void keepsCallDepthLimitUncertainInsteadOfTreatingItAsNoPath() {
        Fact endpoint = endpoint("depth-limit", DepthController.class, "load", "GET", "/depth-limit");
        Fact method = method("depth-limit-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        Fact chain = chain("depth-limit");
        Fact policy = policy("PERMIT_ALL", chain);

        AnalysisReport report = executeWithUrl(List.of(endpoint, method, chain, policy));

        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.relations().stream().noneMatch(relation ->
                relation.targetKey().equals(method.subjectKey())));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("분석 한도")
                        && diagnostic.summary().contains(method.subjectKey())));
    }

    @Test
    void retainsTargetCallAtConfiguredDepthBoundary() {
        Fact endpoint = endpoint("depth-boundary", C9BoundaryController.class, "load", "GET", "/depth-boundary");
        Fact method = method("depth-boundary-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        Relation relation = report.relations().stream()
                .filter(candidate -> candidate.targetKey().equals(method.subjectKey()))
                .findFirst()
                .orElseThrow();
        assertEquals("EXTERNAL_BEAN", relation.attributes().get("invocationKind"));
        assertTrue(report.diagnostics().stream().noneMatch(diagnostic ->
                diagnostic.summary().contains("분석 한도")));
    }

    @Test
    void reportsUnknownForOnlyUnreadableSupportedPath() {
        Fact endpoint = endpoint("unreadable-only", C9UnreadableOnlyController.class,
                "load", "GET", "/unreadable-only");
        Fact method = method("unreadable-only-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");

        AnalysisReport report = executeWithUnreadableResource(List.of(endpoint, method), C9UnreadablePath.class);

        assertTrue(report.relations().stream().noneMatch(relation ->
                relation.targetKey().equals(method.subjectKey())));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("바이트코드 확인 불가")));
    }

    @Test
    void keepsDeterministicObservedLocationAcrossDiamondAndCycle() {
        Fact endpoint = endpoint("diamond-cycle", C9DiamondController.class, "load", "GET", "/diamond-cycle");
        Fact method = method("diamond-cycle-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");

        AnalysisReport first = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);
        AnalysisReport second = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        Relation firstRelation = first.relations().stream()
                .filter(candidate -> candidate.targetKey().equals(method.subjectKey()))
                .findFirst()
                .orElseThrow();
        Relation secondRelation = second.relations().stream()
                .filter(candidate -> candidate.targetKey().equals(method.subjectKey()))
                .findFirst()
                .orElseThrow();
        Evidence callEvidence = first.evidence().stream()
                .filter(evidence -> firstRelation.evidenceIds().contains(evidence.id())
                        && evidence.source() == EvidenceSource.CODE_PATTERN)
                .findFirst()
                .orElseThrow();

        assertTrue(callEvidence.location().contains("C9DiamondLeft#call"));
        assertEquals(firstRelation.id(), secondRelation.id());
        assertEquals(firstRelation.evidenceIds(), secondRelation.evidenceIds());
        assertEquals(AnalysisStatus.PARTIAL, status(first));
        assertTrue(first.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("분석 한도")));
    }

    @Test
    void keepsEndpointSpecificCallPathsWhenOneMethodIsDirectAndAnotherIsExternal() {
        Fact directEndpoint = endpoint("direct-service", SpringGuardedService.class, "find", "GET", "/direct-service");
        Fact externalEndpoint = endpoint("external-service", SpringController.class, "load", "GET", "/external-service");
        Fact method = method("shared-service-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");

        AnalysisReport report = execute(List.of(directEndpoint, externalEndpoint, method),
                AnalysisStatus.READY, AnalysisStatus.READY);

        assertEquals(2, report.relations().size());
        assertTrue(report.relations().stream().anyMatch(relation ->
                directEndpoint.attributes().get("handler").equals(relation.sourceKey())));
        assertTrue(report.relations().stream().anyMatch(relation ->
                externalEndpoint.attributes().get("handler").equals(relation.sourceKey())));
    }

    @Test
    void doesNotConfirmSelfInvocationAsProxyProtected() {
        Fact endpoint = endpoint("self", GuardedService.class, "viaSelf", "GET", "/self");
        Fact method = method("self-method", GuardedService.class, "find", "PRE_AUTHORIZE", true, "preAuthorizeAdvisor");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        Relation selfInvocation = report.relations().stream()
                .filter(relation -> "METHOD".equals(relation.attributes().get("policySource")))
                .findFirst().orElseThrow();
        assertEquals("SELF_INVOCATION", selfInvocation.attributes().get("invocationKind"));
        assertEquals("NOT_APPLICABLE", selfInvocation.attributes().get("proxyApplicability"));
        assertEquals(Confidence.UNKNOWN, selfInvocation.confidence());
        assertTrue(report.evidence().stream().anyMatch(evidence ->
                selfInvocation.evidenceIds().contains(evidence.id())
                        && evidence.source() == EvidenceSource.CODE_PATTERN
                        && evidence.location().contains("viaSelf")
                        && evidence.location().contains("find")));
        assertTrue(report.relations().stream().noneMatch(relation ->
                "METHOD".equals(relation.attributes().get("policySource"))
                        && relation.confidence() == Confidence.CONFIRMED));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("호출 경로") || diagnostic.summary().contains("Self")));
    }

    @Test
    void distinguishesAnotherInstanceCallFromThisInvocation() {
        Fact endpoint = endpoint("other-instance", GuardedService.class, "viaOther", "GET", "/other-instance");
        Fact method = method("other-instance-method", GuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().isEmpty());
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("Spring 관리 Proxy Bean")));
        assertFalse(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("Self Invocation")));
    }

    @Test
    void doesNotConfirmWhenConfirmedAndSelfInvocationPathsCoexist() {
        Fact endpoint = endpoint("mixed", MixedService.class, "load", "GET", "/mixed");
        Fact method = method("mixed-method", MixedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springMixedService");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().isEmpty());
        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("Self Invocation")
                        || diagnostic.summary().contains("Receiver")
                        || diagnostic.summary().contains("호출 경로")), report.diagnostics().toString());
    }

    @Test
    void preservesConfirmedRelationsWhenMethodCollectionIsPartial() {
        Fact endpoint = endpoint("partial", DirectController.class, "direct", "GET", "/partial");
        Fact method = method("partial-method", DirectController.class, "direct", "SECURED", true, "securedAdvisor");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.PARTIAL);

        assertEquals(1, report.relations().size());
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void distinguishesNoDeclarationsFromAnEmptyPartialCollection() {
        Fact endpoint = endpoint("empty", DirectController.class, "direct", "GET", "/empty");

        AnalysisReport ready = execute(List.of(endpoint), AnalysisStatus.READY, AnalysisStatus.READY);
        AnalysisReport partial = execute(List.of(endpoint), AnalysisStatus.READY, AnalysisStatus.PARTIAL);

        assertTrue(ready.relations().isEmpty());
        assertEquals(AnalysisStatus.READY, status(ready));
        assertTrue(partial.relations().isEmpty());
        assertEquals(AnalysisStatus.PARTIAL, status(partial));
    }

    @Test
    void mergesSharedHandlerEvidenceWithoutRelationIdConflict() {
        Fact first = endpoint("shared-a", DirectController.class, "direct", "GET", "/shared-a");
        Fact second = endpoint("shared-b", DirectController.class, "direct", "POST", "/shared-b");
        Fact method = method("shared-method", DirectController.class, "direct", "PRE_AUTHORIZE", true, "preAuthorizeAdvisor");

        AnalysisReport report = execute(List.of(first, second, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertEquals(1, report.relations().size());
        assertTrue(report.relations().get(0).evidenceIds().contains("endpoint-evidence-shared-a"));
        assertTrue(report.relations().get(0).evidenceIds().contains("endpoint-evidence-shared-b"));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void keepsMethodEvidenceAndGraphReferencesConsistent() {
        Fact endpoint = endpoint("graph", DirectController.class, "direct", "GET", "/graph");
        Fact method = method("graph-method", DirectController.class, "direct", "ROLES_ALLOWED", true, "jsr250Advisor");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);
        SecurityGraph graph = new GraphBuilder().build("account", report);

        assertEquals(2, graph.edges().size());
        assertTrue(graph.edges().stream().anyMatch(edge -> edge.type() == EdgeType.SECURED_BY));
        assertTrue(graph.edges().stream().anyMatch(edge -> edge.type() == EdgeType.FLOWS_TO));
        assertTrue(graph.edges().stream().allMatch(edge -> edge.evidenceIds().stream()
                .allMatch(id -> report.evidence().stream().anyMatch(evidence -> evidence.id().equals(id)))));
    }

    @Test
    void doesNotCreateRelationForAnnotationWithoutItsMatchingAdvisor() {
        Fact endpoint = endpoint("advisor", DirectController.class, "direct", "GET", "/advisor");
        Fact method = method("advisor-method", DirectController.class, "direct", "SECURED", true, null);

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertTrue(report.relations().isEmpty());
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void preservesComplexSpelWithoutInferringAnAuthority() {
        Fact endpoint = endpoint("spel", DirectController.class, "direct", "GET", "/spel");
        Fact method = method("spel-method", DirectController.class, "direct", "PRE_AUTHORIZE", true,
                "preAuthorizeAdvisor", "EXPRESSION");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertEquals(1, report.relations().size());
        assertFalse(report.relations().get(0).attributes().containsKey("requiredAuthority"));
        assertEquals(AnalysisStatus.PARTIAL, status(report));
    }

    @Test
    void preservesMethodRelationAcrossUrlPolicyVariantsWithoutFindingInference() {
        for (String policyKind : List.of("PERMIT_ALL", "AUTHENTICATED", "AUTHORITY_REQUIRED")) {
            Fact endpoint = endpoint("url-" + policyKind, DirectController.class, "direct", "GET", "/url");
            Fact method = method("url-method-" + policyKind, DirectController.class, "direct",
                    "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", "HAS_AUTHORITY",
                    DirectController.class.getSimpleName(), "ROLE_STAFF");
            Fact chain = chain(policyKind);
            Fact policy = policy(policyKind, chain);
            AnalysisReport report = executeWithUrl(List.of(endpoint, method, chain, policy));

            assertTrue(report.relations().stream().anyMatch(relation ->
                    relation.type() == EdgeType.SECURED_BY && relation.targetKey().equals(method.subjectKey())),
                    report.relations().toString());
            assertFalse(report.diagnostics().stream().anyMatch(diagnostic ->
                    diagnostic.summary().contains("Finding") || diagnostic.summary().contains("취약")));
            assertTrue(report.diagnostics().isEmpty(), report.diagnostics().toString());
            if ("AUTHORITY_REQUIRED".equals(policyKind)) {
                assertTrue(report.relations().stream().anyMatch(relation ->
                        "URL".equals(relation.attributes().get("policySource"))
                                && "ROLE_STAFF".equals(relation.attributes().get("requiredAuthority"))));
            }
        }
    }

    @Test
    void reportsUncertaintyForComplexMethodPolicyDuringUrlComparison() {
        Fact endpoint = endpoint("complex-policy", DirectController.class, "direct", "GET", "/complex-policy");
        Fact method = method("complex-policy-method", DirectController.class, "direct",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", "EXPRESSION");
        Fact chain = chain("complex-policy");
        Fact policy = policy("AUTHORITY_REQUIRED", chain);

        AnalysisReport report = executeWithUrl(List.of(endpoint, method, chain, policy));

        assertEquals(AnalysisStatus.PARTIAL, status(report), report.diagnostics().toString());
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("정책") && diagnostic.summary().contains("비교")));
    }

    @Test
    void preservesKnownAuthorityDifferenceWithoutReportingAnError() {
        Fact endpoint = endpoint("authority-difference", DirectController.class, "direct", "GET", "/authority-difference");
        Fact method = method("authority-difference-method", DirectController.class, "direct",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", "HAS_AUTHORITY",
                DirectController.class.getSimpleName(), "ROLE_ADMIN");
        Fact chain = chain("authority-difference");
        Fact policy = policy("AUTHORITY_REQUIRED", chain);

        AnalysisReport report = executeWithUrl(List.of(endpoint, method, chain, policy));

        assertEquals(AnalysisStatus.READY, status(report));
        assertTrue(report.diagnostics().isEmpty(), report.diagnostics().toString());
    }

    @Test
    void normalizesHasRoleAuthorityForUrlComparison() {
        Fact endpoint = endpoint("has-role", DirectController.class, "direct", "GET", "/has-role");
        Fact method = method("has-role-method", DirectController.class, "direct",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", "HAS_ROLE",
                DirectController.class.getSimpleName(), "STAFF");
        Fact chain = chain("has-role");
        Fact policy = policy("AUTHORITY_REQUIRED", chain);

        AnalysisReport report = executeWithUrl(List.of(endpoint, method, chain, policy));

        assertEquals(AnalysisStatus.READY, status(report));
        assertTrue(report.diagnostics().isEmpty(), report.diagnostics().toString());
    }

    @Test
    void keepsCompositeAuthorityComparisonUnknown() {
        Fact endpoint = endpoint("composite-authority", DirectController.class, "direct", "GET", "/composite-authority");
        Fact method = method("composite-authority-method", DirectController.class, "direct",
                "SECURED", true, "securedAdvisor", "SECURED",
                DirectController.class.getSimpleName(), "ROLE_ADMIN,ROLE_STAFF");
        Fact chain = chain("composite-authority");
        Fact policy = policy("AUTHORITY_REQUIRED", chain);

        AnalysisReport report = executeWithUrl(List.of(endpoint, method, chain, policy));

        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("정책") && diagnostic.summary().contains("비교")));
    }

    @Test
    void doesNotTreatAnUnrelatedMethodDeclarationAsAnHttpAnalysisFailure() {
        Fact endpoint = endpoint("independent", DirectController.class, "direct", "GET", "/independent");
        Fact method = method("independent-direct", DirectController.class, "direct",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", "HAS_AUTHORITY",
                DirectController.class.getSimpleName(), "ROLE_STAFF");
        Fact unrelated = method("independent-service", OtherService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor");
        Fact chain = chain("independent");
        Fact policy = policy("PERMIT_ALL", chain);

        AnalysisReport report = executeWithUrl(List.of(endpoint, method, unrelated, chain, policy));

        assertEquals(AnalysisStatus.READY, status(report), report.diagnostics().toString());
        assertEquals(1, report.relations().stream()
                .filter(relation -> "METHOD".equals(relation.attributes().get("policySource")))
                .count());
        assertFalse(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains(unrelated.subjectKey())));
    }

    @Test
    void doesNotReportReadyWhenSecurityChainStatusIsMissing() {
        Fact endpoint = endpoint("missing-chain", DirectController.class, "direct", "GET", "/missing-chain");
        Fact method = method("missing-chain-method", DirectController.class, "direct",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.relations().stream().anyMatch(relation ->
                relation.targetKey().equals(method.subjectKey())));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("SecurityChain 수집 상태 부재")));
    }

    @Test
    void retainsObservedTargetCallWhenIndependentPathExceedsDepthLimit() {
        Fact endpoint = endpoint("depth-with-target", C9DepthController.class, "load", "GET", "/depth-with-target");
        Fact method = method("depth-with-target-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");

        AnalysisReport report = execute(List.of(endpoint, method), AnalysisStatus.READY, AnalysisStatus.READY);

        Relation relation = report.relations().stream()
                .filter(candidate -> candidate.targetKey().equals(method.subjectKey()))
                .findFirst()
                .orElseThrow();
        assertEquals("EXTERNAL_BEAN", relation.attributes().get("invocationKind"));
        assertEquals(Confidence.UNKNOWN, relation.confidence());
        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.diagnostics().stream().anyMatch(diagnostic ->
                diagnostic.summary().contains("분석 한도")));
        assertTrue(report.evidence().stream().anyMatch(evidence ->
                evidence.source() == EvidenceSource.CODE_PATTERN
                        && evidence.location().contains("C9DepthController#load")));
    }

    @Test
    void retainsObservedTargetCallWhenIndependentClassResourceIsUnreadable() {
        Fact endpoint = endpoint("unreadable-with-target", C9UnreadableController.class,
                "load", "GET", "/unreadable-with-target");
        Fact method = method("unreadable-with-target-method", SpringGuardedService.class, "find",
                "PRE_AUTHORIZE", true, "preAuthorizeAdvisor", null, "springGuardedService");
        AnalysisReport report = executeWithUnreadableResource(
                List.of(endpoint, method), C9UnreadablePath.class);

        Relation relation = report.relations().stream()
                .filter(candidate -> candidate.targetKey().equals(method.subjectKey()))
                .findFirst()
                .orElseThrow();
        assertEquals("EXTERNAL_BEAN", relation.attributes().get("invocationKind"));
        assertEquals(Confidence.UNKNOWN, relation.confidence());
        assertEquals(AnalysisStatus.PARTIAL, status(report));
        assertTrue(report.evidence().stream().anyMatch(evidence ->
                evidence.source() == EvidenceSource.CODE_PATTERN
                        && evidence.location().contains("C9UnreadableController#load")));
    }

    private AnalysisReport execute(List<Fact> facts, AnalysisStatus endpointStatus, AnalysisStatus methodStatus) {
        List<Evidence> evidence = facts.stream()
                .flatMap(fact -> fact.evidenceIds().stream())
                .distinct()
                .map(id -> new Evidence(id, EvidenceSource.RUNTIME, "test", "test evidence"))
                .toList();
        Map<String, AnalysisStatus> statuses = new LinkedHashMap<>();
        statuses.put("starter-endpoint-mapping", endpointStatus);
        statuses.put("security-method-authorization", methodStatus);
        CollectionReport collectionReport = new CollectionReport(facts, evidence, statuses, List.of());
        return new AnalysisProvider().execute(
                new AnalysisContext(collectionReport, "account"),
                List.of(new MethodSecurityAnalysisAdapter()));
    }

    private AnalysisReport executeWithUnreadableResource(List<Fact> facts, Class<?> unreadableClass) {
        ClassLoader previous = Thread.currentThread().getContextClassLoader();
        String unreadableResource = unreadableClass.getName().replace('.', '/') + ".class";
        Thread.currentThread().setContextClassLoader(new ClassLoader(previous) {
            @Override
            public java.io.InputStream getResourceAsStream(String name) {
                return unreadableResource.equals(name) ? null : super.getResourceAsStream(name);
            }
        });
        try {
            return execute(facts, AnalysisStatus.READY, AnalysisStatus.READY);
        } finally {
            Thread.currentThread().setContextClassLoader(previous);
        }
    }

    private AnalysisStatus status(AnalysisReport report) {
        return report.statusByAdapter().get("security-method-authorization-analysis");
    }

    private AnalysisReport executeCollected(Fact endpoint, Fact method, CollectionResult collected) {
        List<Fact> facts = List.of(endpoint, method);
        List<Evidence> evidence = new ArrayList<>(collected.evidence());
        evidence.add(new Evidence(endpoint.evidenceIds().get(0), EvidenceSource.RUNTIME,
                "test", "test endpoint"));
        CollectionReport collectionReport = new CollectionReport(
                facts, evidence,
                Map.of("starter-endpoint-mapping", AnalysisStatus.READY,
                        "security-method-authorization", collected.status()),
                List.of());
        return new AnalysisProvider().execute(
                new AnalysisContext(collectionReport, "account"),
                List.of(new MethodSecurityAnalysisAdapter()));
    }

    private AnalysisReport executeWithUrl(List<Fact> facts) {
        List<Evidence> evidence = facts.stream()
                .flatMap(fact -> fact.evidenceIds().stream())
                .distinct()
                .map(id -> new Evidence(id, EvidenceSource.RUNTIME, "test", "test evidence"))
                .toList();
        Map<String, AnalysisStatus> statuses = new LinkedHashMap<>();
        statuses.put("starter-endpoint-mapping", AnalysisStatus.READY);
        statuses.put("security-chain", AnalysisStatus.READY);
        statuses.put("security-method-authorization", AnalysisStatus.READY);
        CollectionReport collectionReport = new CollectionReport(facts, evidence, statuses, List.of());
        return new AnalysisProvider().execute(
                new AnalysisContext(collectionReport, "account"),
                List.of(new EndpointChainMatchingAnalysisAdapter(),
                        new MethodSecurityAnalysisAdapter()));
    }

    private Fact endpoint(String key, Class<?> type, String methodName, String httpMethod, String path) {
        Map<String, String> attributes = new LinkedHashMap<>();
        attributes.put("httpMethod", httpMethod);
        attributes.put("path", path);
        attributes.put("handler", handler(type, methodName));
        attributes.put("mvcPathPatternSettings", "DEFAULT");
        return new Fact("endpoint-fact-" + key, "ENDPOINT_MAPPING", "endpoint|" + key,
                attributes, List.of("endpoint-evidence-" + key));
    }

    private Fact method(
            String key, Class<?> type, String methodName, String annotationType,
            boolean proxyDetected, String infrastructure
    ) {
        return method(key, type, methodName, annotationType, proxyDetected, infrastructure,
                null, type.getSimpleName());
    }

    private Fact method(
            String key, Class<?> type, String methodName, String annotationType,
            boolean proxyDetected, String infrastructure, String expressionKind
    ) {
        return method(key, type, methodName, annotationType, proxyDetected, infrastructure,
                expressionKind, type.getSimpleName());
    }

    private Fact method(
            String key, Class<?> type, String methodName, String annotationType,
            boolean proxyDetected, String infrastructure, String expressionKind, String beanName
    ) {
        return method(key, type, methodName, annotationType, proxyDetected, infrastructure,
                expressionKind, beanName, null);
    }

    private Fact method(
            String key, Class<?> type, String methodName, String annotationType,
            boolean proxyDetected, String infrastructure, String expressionKind,
            String beanName, String requiredAuthority
    ) {
        String handler = handler(type, methodName);
        Map<String, String> attributes = new LinkedHashMap<>();
        attributes.put("handler", handler);
        attributes.put("declarationKind", "METHOD");
        attributes.put("annotationType", annotationType);
        attributes.put("policySource", "METHOD");
        attributes.put("targetClass", type.getName());
        attributes.put("beanName", beanName);
        attributes.put("proxyDetected", Boolean.toString(proxyDetected));
        if (infrastructure != null) {
            attributes.put("methodSecurityInfrastructure", infrastructure);
        }
        if (expressionKind != null) {
            attributes.put("expressionKind", expressionKind);
        }
        if (requiredAuthority != null) {
            attributes.put("requiredAuthority", requiredAuthority);
        }
        return new Fact("method-fact-" + key, "METHOD_AUTHORIZATION", "method|" + key,
                attributes, List.of("method-evidence-" + key));
    }

    private Fact chain(String key) {
        Map<String, String> attributes = new LinkedHashMap<>();
        attributes.put("chainKey", "proxy|" + key);
        attributes.put("chainOrder", "1");
        attributes.put("matcherType", "ANY");
        attributes.put("matcherCondition", "ANY");
        attributes.put("proxyBeanName", "proxy");
        return new Fact("chain-fact-" + key, "SECURITY_CHAIN", "chain|" + key,
                attributes, List.of("chain-evidence-" + key));
    }

    private Fact policy(String key, Fact chain) {
        Map<String, String> attributes = new LinkedHashMap<>();
        attributes.put("chainKey", chain.attributes().get("chainKey"));
        attributes.put("chainOrder", "1");
        attributes.put("policyOrder", "1");
        attributes.put("policyKind", key);
        attributes.put("policyMatcherType", "ANY");
        attributes.put("policyMatcherCondition", "ANY");
        attributes.put("policySource", "URL");
        attributes.put("proxyBeanName", "proxy");
        if ("AUTHORITY_REQUIRED".equals(key)) {
            attributes.put("requiredAuthority", "ROLE_STAFF");
            attributes.put("authorityOperator", "ALL");
        }
        return new Fact("policy-fact-" + key, "URL_AUTHORIZATION", "policy|" + key,
                attributes, List.of("policy-evidence-" + key));
    }

    private String handler(Class<?> type, String methodName) {
        java.lang.reflect.Method method = java.util.Arrays.stream(type.getDeclaredMethods())
                .filter(candidate -> candidate.getName().equals(methodName))
                .findFirst()
                .orElseThrow();
        String parameters = java.util.Arrays.stream(method.getParameterTypes())
                .map(Class::getName)
                .reduce((first, second) -> first + "," + second)
                .orElse("");
        return type.getName() + "#" + methodName + "(" + parameters + ")";
    }

    static class DirectController {
        public String direct() {
            return "direct";
        }
    }

    static class ServiceController {
        private final GuardedService guardedService = new GuardedService();

        public String load(String value) {
            return guardedService.find(value);
        }
    }

    static class GuardedService {
        private final GuardedService peer = new GuardedService();

        public String find(String value) {
            return value;
        }

        public String viaSelf(String value) {
            return this.find(value);
        }

        public String viaOther(String value) {
            return peer.find(value);
        }
    }

    static class OtherService {
        public String find(String value) {
            return value;
        }
    }

    static class MixedService {
        private final MixedService springMixedService;

        MixedService(MixedService springMixedService) {
            this.springMixedService = springMixedService;
        }

        public String load(String value) {
            springMixedService.find(value);
            return this.find(value);
        }

        public String find(String value) {
            return value;
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableMethodSecurity
    static class SpringConfiguration {
        @Bean
        SpringGuardedService springGuardedService() {
            return new SpringGuardedService();
        }

        @Bean
        SpringController springController(SpringGuardedService service) {
            return new SpringController(service);
        }

        @Bean
        DirectProtectedHandler directProtectedHandler() {
            return new DirectProtectedHandler();
        }
    }

    static class SpringGuardedService {
        @PreAuthorize("hasAuthority('ROLE_STAFF')")
        public String find(String value) {
            return value;
        }

        public String viaSelf(String value) {
            return this.find(value);
        }
    }

    static class DirectProtectedHandler {
        @PreAuthorize("hasAuthority('ROLE_STAFF')")
        public String handle(String value) {
            return value;
        }
    }

    static class SpringController {
        private final SpringGuardedService springGuardedService;

        SpringController(SpringGuardedService springGuardedService) {
            this.springGuardedService = springGuardedService;
        }

        public String load(String value) {
            new Object();
            return springGuardedService.find(value);
        }
    }

    static class C9DepthController {
        private final SpringGuardedService springGuardedService;
        private final C9DepthPath path;

        C9DepthController(SpringGuardedService springGuardedService, C9DepthPath path) {
            this.springGuardedService = springGuardedService;
            this.path = path;
        }

        public String load(String value) {
            springGuardedService.find(value);
            path.enter();
            return value;
        }
    }

    static class C9BoundaryController {
        private final C9BoundaryPath path;

        C9BoundaryController(C9BoundaryPath path) {
            this.path = path;
        }

        public String load(String value) {
            path.enter();
            return value;
        }
    }

    static class C9BoundaryPath {
        private final C9BoundaryNext next;

        C9BoundaryPath(C9BoundaryNext next) {
            this.next = next;
        }

        void enter() {
            next.advance();
        }
    }

    static class C9BoundaryNext {
        private final SpringGuardedService springGuardedService;

        C9BoundaryNext(SpringGuardedService springGuardedService) {
            this.springGuardedService = springGuardedService;
        }

        void advance() {
            springGuardedService.find("boundary");
        }
    }

    static class C9DepthPath {
        private final C9DepthNext next;

        C9DepthPath(C9DepthNext next) {
            this.next = next;
        }

        void enter() {
            next.advance();
        }
    }

    static class C9DepthNext {
        private final C9DepthLeaf leaf;

        C9DepthNext(C9DepthLeaf leaf) {
            this.leaf = leaf;
        }

        void advance() {
            leaf.finish();
        }
    }

    static class C9DepthLeaf {
        void finish() {
        }
    }

    static class C9UnreadableController {
        private final SpringGuardedService springGuardedService;
        private final C9UnreadablePath path;

        C9UnreadableController(SpringGuardedService springGuardedService, C9UnreadablePath path) {
            this.springGuardedService = springGuardedService;
            this.path = path;
        }

        public String load(String value) {
            springGuardedService.find(value);
            path.descend();
            return value;
        }
    }

    static class C9UnreadablePath {
        void descend() {
        }
    }

    static class C9UnreadableOnlyController {
        private final C9UnreadablePath path;

        C9UnreadableOnlyController(C9UnreadablePath path) {
            this.path = path;
        }

        public String load(String value) {
            path.descend();
            return value;
        }
    }

    static class C9DiamondController {
        private final C9DiamondLeft left;
        private final C9DiamondRight right;

        C9DiamondController(C9DiamondLeft left, C9DiamondRight right) {
            this.left = left;
            this.right = right;
        }

        public String load(String value) {
            left.call();
            right.call();
            return value;
        }
    }

    static class C9DiamondLeft {
        private final SpringGuardedService springGuardedService;

        C9DiamondLeft(SpringGuardedService springGuardedService) {
            this.springGuardedService = springGuardedService;
        }

        void call() {
            springGuardedService.find("left");
            springGuardedService.find("repeat");
        }
    }

    static class C9DiamondRight {
        private final SpringGuardedService springGuardedService;
        private final C9Cycle cycle;

        C9DiamondRight(SpringGuardedService springGuardedService, C9Cycle cycle) {
            this.springGuardedService = springGuardedService;
            this.cycle = cycle;
        }

        void call() {
            springGuardedService.find("right");
            cycle.next();
        }
    }

    static class C9Cycle {
        void next() {
            this.next();
        }
    }

    static class OrdinaryController {
        private final SpringGuardedService springGuardedService;

        OrdinaryController(SpringGuardedService springGuardedService) {
            this.springGuardedService = springGuardedService;
        }

        public String load(String value) {
            return springGuardedService.find(value);
        }
    }

    static class QualifiedController {
        private final SpringGuardedService protectedService;

        QualifiedController(@Qualifier("springGuardedService") SpringGuardedService protectedService) {
            this.protectedService = protectedService;
        }

        public String load(String value) {
            return protectedService.find(value);
        }
    }

    static class ConflictingQualifierController {
        private final SpringGuardedService springGuardedService;

        ConflictingQualifierController(
                @Qualifier("otherSpringGuardedService") SpringGuardedService springGuardedService) {
            this.springGuardedService = springGuardedService;
        }

        public String load(String value) {
            return springGuardedService.find(value);
        }
    }

    static class MetaQualifierController {
        private final SpringGuardedService springGuardedService;

        MetaQualifierController(@OtherServiceQualifier SpringGuardedService springGuardedService) {
            this.springGuardedService = springGuardedService;
        }

        public String load(String value) {
            return springGuardedService.find(value);
        }
    }

    @java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)
    @java.lang.annotation.Target(java.lang.annotation.ElementType.PARAMETER)
    @Qualifier("otherSpringGuardedService")
    @interface OtherServiceQualifier {
    }

    static class PeerReceiverController {
        private final SpringGuardedService springGuardedService;
        private final PeerReceiverController peer;

        PeerReceiverController(
                @Qualifier("springGuardedService") SpringGuardedService springGuardedService,
                PeerReceiverController peer) {
            this.springGuardedService = springGuardedService;
            this.peer = peer;
        }

        public String load(String value) {
            return peer.springGuardedService.find(value);
        }
    }

    static class UnusedConstructorController {
        private SpringGuardedService springGuardedService;

        @Autowired
        UnusedConstructorController() {
        }

        UnusedConstructorController(
                @Qualifier("springGuardedService") SpringGuardedService springGuardedService) {
            this.springGuardedService = springGuardedService;
        }

        public String load(String value) {
            return springGuardedService.find(value);
        }

        boolean hasService() {
            return springGuardedService != null;
        }
    }

    static class OtherFieldOwner {
        private SpringGuardedService springGuardedService;
    }

    static class OtherFieldOwnerController {
        private SpringGuardedService springGuardedService;
        private final OtherFieldOwner other;

        OtherFieldOwnerController(
                @Qualifier("springGuardedService") SpringGuardedService springGuardedService,
                OtherFieldOwner other) {
            this.other = other;
            other.springGuardedService = springGuardedService;
        }

        public String load(String value) {
            return springGuardedService.find(value);
        }
    }

    static class WideConstructorController {
        private final SpringGuardedService service;

        WideConstructorController(long sequence, double amount,
                                  @Qualifier("springGuardedService") SpringGuardedService service) {
            this.service = service;
        }

        public String load(String value) {
            return service.find(value);
        }
    }

    static class ConditionalConstructorController {
        private SpringGuardedService springGuardedService;

        ConditionalConstructorController(boolean assign,
                                         @Qualifier("springGuardedService") SpringGuardedService service) {
            if (assign) {
                this.springGuardedService = service;
            }
        }

        public String load(String value) {
            return springGuardedService.find(value);
        }
    }

    static class SetterReassignedController {
        private SpringGuardedService service;

        SetterReassignedController(@Qualifier("springGuardedService") SpringGuardedService service) {
            this.service = service;
        }

        @Autowired
        void setService(@Qualifier("otherSpringGuardedService") SpringGuardedService service) {
            this.service = service;
        }

        public String load(String value) {
            return service.find(value);
        }

        SpringGuardedService service() {
            return service;
        }
    }

    static class BaseFieldController {
        protected final SpringGuardedService springGuardedService;

        BaseFieldController(@Qualifier("baseSpringGuardedService") SpringGuardedService service) {
            this.springGuardedService = service;
        }
    }

    static class ShadowedFieldController extends BaseFieldController {
        private final SpringGuardedService springGuardedService;

        ShadowedFieldController(
                @Qualifier("baseSpringGuardedService") SpringGuardedService base,
                @Qualifier("springGuardedService") SpringGuardedService shadow) {
            super(base);
            this.springGuardedService = shadow;
        }

        public String load(String value) {
            return this.springGuardedService.find(value);
        }
    }

    static class InheritedFieldController extends BaseFieldController {
        InheritedFieldController(@Qualifier("springGuardedService") SpringGuardedService service) {
            super(service);
        }

        public String load(String value) {
            return super.springGuardedService.find(value);
        }
    }

    static class ConditionalReceiverController {
        private final SpringGuardedService springGuardedService;
        private final SpringGuardedService otherSpringGuardedService;

        ConditionalReceiverController(
                @Qualifier("springGuardedService") SpringGuardedService springGuardedService,
                @Qualifier("otherSpringGuardedService") SpringGuardedService otherSpringGuardedService) {
            this.springGuardedService = springGuardedService;
            this.otherSpringGuardedService = otherSpringGuardedService;
        }

        public String load(boolean useOther, String value) {
            SpringGuardedService receiver = useOther ? otherSpringGuardedService : springGuardedService;
            return receiver.find(value);
        }
    }

    static class SwitchReceiverController {
        private final SpringGuardedService springGuardedService;
        private final SpringGuardedService otherSpringGuardedService;

        SwitchReceiverController(
                @Qualifier("springGuardedService") SpringGuardedService springGuardedService,
                @Qualifier("otherSpringGuardedService") SpringGuardedService otherSpringGuardedService) {
            this.springGuardedService = springGuardedService;
            this.otherSpringGuardedService = otherSpringGuardedService;
        }

        public String load(int choice, String value) {
            SpringGuardedService receiver;
            switch (choice) {
                case 0 -> receiver = springGuardedService;
                default -> receiver = otherSpringGuardedService;
            }
            return receiver.find(value);
        }
    }

    static class UnqualifiedController {
        private final SpringGuardedService service;

        UnqualifiedController(SpringGuardedService service) {
            this.service = service;
        }

        public String load(String value) {
            return service.find(value);
        }
    }

    interface InterfaceGuardedContract {
        String find(String value);
    }

    static class InterfaceGuardedService implements InterfaceGuardedContract {
        @Override
        public String find(String value) {
            return value;
        }
    }

    static class InterfaceController {
        private final InterfaceGuardedContract interfaceGuardedService;

        InterfaceController(InterfaceGuardedContract interfaceGuardedService) {
            this.interfaceGuardedService = interfaceGuardedService;
        }

        public String load(String value) {
            return interfaceGuardedService.find(value);
        }
    }

    static class IntermediateController {
        private final IntermediateFirst first;

        IntermediateController(IntermediateFirst first) {
            this.first = first;
        }

        public String load(String value) {
            return first.load(value);
        }
    }

    static class IntermediateFirst {
        private final IntermediateSecond second;

        IntermediateFirst(IntermediateSecond second) {
            this.second = second;
        }

        public String load(String value) {
            return second.load(value);
        }
    }

    static class IntermediateSecond {
        private final SpringGuardedService springGuardedService;

        IntermediateSecond(SpringGuardedService springGuardedService) {
            this.springGuardedService = springGuardedService;
        }

        public String load(String value) {
            return springGuardedService.find(value);
        }
    }

    static class DepthController {
        private final DepthFirst first = new DepthFirst();

        public String load(String value) {
            return first.load(value);
        }
    }

    static class DepthFirst {
        private final DepthSecond second = new DepthSecond();

        public String load(String value) {
            return second.load(value);
        }
    }

    static class DepthSecond {
        private final DepthThird third = new DepthThird();

        public String load(String value) {
            return third.load(value);
        }
    }

    static class DepthThird {
        private final SpringGuardedService springGuardedService = new SpringGuardedService();

        public String load(String value) {
            return springGuardedService.find(value);
        }
    }
}
