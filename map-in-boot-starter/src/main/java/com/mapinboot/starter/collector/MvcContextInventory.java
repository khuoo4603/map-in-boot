package com.mapinboot.starter.collector;

import jakarta.servlet.ServletContext;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.IdentityHashMap;
import java.util.List;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.FrameworkServlet;

// 실제 DispatcherServlet 하위 Context 식별
final class MvcContextInventory {
    private MvcContextInventory() {
    }

    static Inventory find(ApplicationContext root) {
        List<ApplicationContext> contexts = new ArrayList<>();
        IdentityHashMap<ApplicationContext, Boolean> seen = new IdentityHashMap<>();
        addHierarchy(root, contexts, seen);
        boolean complete = true;
        ServletContext servletContext = null;
        if (root instanceof WebApplicationContext webContext) {
            try {
                servletContext = webContext.getServletContext();
            } catch (RuntimeException exception) {
                complete = false;
            }
        }
        if (servletContext != null) {
            try {
                Enumeration<String> attributes = servletContext.getAttributeNames();
                while (attributes.hasMoreElements()) {
                    String name = attributes.nextElement();
                    if (!name.startsWith(FrameworkServlet.SERVLET_CONTEXT_PREFIX)) continue;
                    Object value = servletContext.getAttribute(name);
                    if (value instanceof WebApplicationContext child && isActive(child)) {
                        addHierarchy(child, contexts, seen);
                    }
                }
            } catch (RuntimeException exception) {
                complete = false;
            }
        }
        return new Inventory(List.copyOf(contexts), complete);
    }

    static String mappingName(ApplicationContext root, ApplicationContext owner, String beanName) {
        if (root == owner) return beanName;
        return RuntimeData.contextScope(owner) + ":" + beanName;
    }

    private static boolean isActive(ApplicationContext context) {
        return !(context instanceof ConfigurableApplicationContext configurable) || configurable.isActive();
    }

    private static void addHierarchy(ApplicationContext context, List<ApplicationContext> contexts,
                                     IdentityHashMap<ApplicationContext, Boolean> seen) {
        ApplicationContext current = context;
        while (current != null && seen.put(current, Boolean.TRUE) == null) {
            contexts.add(current);
            current = current.getParent();
        }
    }

    record Inventory(List<ApplicationContext> contexts, boolean complete) {
    }
}
