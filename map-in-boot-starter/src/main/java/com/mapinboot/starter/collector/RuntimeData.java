package com.mapinboot.starter.collector;

import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitecture.RuntimeRelationship;
import com.mapinboot.core.snapshot.runtime.RuntimeArchitectureAssembler;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.context.ApplicationContext;
import org.springframework.web.context.WebApplicationContext;

// Runtime Context, Component 및 Relationship 공통 식별
final class RuntimeData {
    private RuntimeData() {
    }

    static String contextScope(ApplicationContext context) {
        List<String> hierarchy = new ArrayList<>();
        ApplicationContext current = context;
        while (current != null) {
            hierarchy.add(current.getClass().getName());
            current = current.getParent();
        }
        java.util.Collections.reverse(hierarchy);
        String path = "";
        if (context instanceof WebApplicationContext webContext && webContext.getServletContext() != null) {
            try { path = webContext.getServletContext().getContextPath(); }
            catch (RuntimeException exception) { path = "UNKNOWN"; }
        }
        return RuntimeArchitectureAssembler.stableContextId(context.getId(), context.getClass().getName(),
                String.join(">", hierarchy) + "|" + path);
    }

    static String componentId(String serviceId, String contextId, String kind, String owner, String structure) {
        return RuntimeArchitectureAssembler.stableId(serviceId, kind, contextId, owner, structure);
    }

    static RuntimeRelationship relationship(String serviceId, String contextId, String sourceId,
                                            String targetId, String kind) {
        String id = RuntimeArchitectureAssembler.stableId(serviceId, "RELATIONSHIP", contextId, kind,
                sourceId + "|" + targetId);
        return new RuntimeRelationship(id, sourceId, targetId, kind,
                RuntimeArchitecture.Confidence.CONFIRMED, Map.of(), List.of());
    }
}
