package com.mapinboot.starter.education;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.mapinboot.core.analysis.model.AnalysisContext;
import com.mapinboot.core.analysis.model.AnalysisResult;
import com.mapinboot.core.collection.model.CollectionReport;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.evidence.Fact;
import com.mapinboot.starter.analyzer.BeanDependencyAnalysisAdapter;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

class BeanDependencyAnalysisAdapterTest {
    private static final String DEPENDENCY_TYPE = "fixture.Dependency";

    @Test
    void reportsQualifierMismatchOnlyWhenSingleSiteHasObservedWrongTypeCandidate() {
        var mismatch = analyze(List.of(owner("owner", "wrong"), site("site", "owner", "missing"),
                candidate("wrong", "wrong")));

        assertEquals(AnalysisStatus.PARTIAL, mismatch.status());
        assertTrue(mismatch.diagnostics().stream()
                .anyMatch(item -> item.summary().contains("Qualifier와 실제 Bean dependency 후보 불일치")));
        assertFalse(mismatch.relations().stream().anyMatch(relation ->
                "site".equals(relation.sourceKey())
                        && "wrong".equals(relation.targetKey())
                        && List.of(MapInBootConstants.FrameworkRelationKind.INJECTS,
                                MapInBootConstants.FrameworkRelationKind.CANDIDATE_TARGET)
                                .contains(relation.attributes().get(MapInBootConstants.RelationAttribute.RELATION_KIND))));

        var ambiguous = analyze(List.of(owner("owner", "first"), site("first-site", "owner", "first"),
                site("second-site", "owner", "second"), candidate("first", "first"), candidate("second", "second")));
        assertFalse(ambiguous.diagnostics().stream()
                .anyMatch(item -> item.summary().contains("Qualifier와 실제 Bean dependency 후보 불일치")));
        assertTrue(ambiguous.relations().stream().anyMatch(relation ->
                "first-site".equals(relation.sourceKey()) && "first".equals(relation.targetKey())
                        && MapInBootConstants.FrameworkRelationKind.INJECTS.equals(relation.attributes()
                                .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
        assertTrue(ambiguous.relations().stream().anyMatch(relation ->
                "second-site".equals(relation.sourceKey()) && "second".equals(relation.targetKey())
                        && MapInBootConstants.FrameworkRelationKind.CANDIDATE_TARGET.equals(relation.attributes()
                                .get(MapInBootConstants.RelationAttribute.RELATION_KIND))));
    }

    private AnalysisResult analyze(List<Fact> facts) {
        var report = new CollectionReport(facts, List.of(),
                Map.of(MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION, AnalysisStatus.READY), List.of());
        return new BeanDependencyAnalysisAdapter().analyze(new AnalysisContext(report, "service"));
    }

    private Fact owner(String key, String dependency) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND, "APPLICATION");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, "context");
        attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, "CONFIRMED");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE, "BEAN");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME, "owner");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_COUNT, "1");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_PREFIX + "0", dependency);
        return new Fact(key, MapInBootConstants.FactType.FRAMEWORK_OBJECT, key, attributes, List.of());
    }

    private Fact site(String key, String ownerKey, String qualifier) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.INJECTION_SITE);
        attributes.put("ownerSubjectKey", ownerKey);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, "context");
        attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, "CONFIRMED");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.DEPENDENCY_TYPE, DEPENDENCY_TYPE);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.GENERIC_TYPE, DEPENDENCY_TYPE);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.DEFERRED, "false");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_COUNT, "1");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.QUALIFIER_PREFIX + "0", qualifier);
        return new Fact(key, MapInBootConstants.FactType.FRAMEWORK_OBJECT, key, attributes, List.of());
    }

    private Fact candidate(String key, String name) {
        Map<String, String> attributes = new TreeMap<>();
        attributes.put(MapInBootConstants.FactAttribute.OBJECT_KIND,
                MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND, "APPLICATION");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.OWNER_KEY, "context");
        attributes.put(MapInBootConstants.FactAttribute.OWNER_CONFIDENCE, "CONFIRMED");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_ROLE, "BEAN");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.REGISTRATION_NAME, name);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.ACTUAL_REGISTRATION_NAME, name);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE, DEPENDENCY_TYPE);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.EXPOSED_TYPE, DEPENDENCY_TYPE);
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.AUTOWIRE_CANDIDATE, "true");
        attributes.put(MapInBootConstants.FrameworkObjectAttribute.ALIAS_COUNT, "0");
        return new Fact(key, MapInBootConstants.FactType.FRAMEWORK_OBJECT, key, attributes, List.of());
    }
}
