package com.mapinboot.starter.collector;

import jakarta.servlet.ServletContext;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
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
        IdentityHashMap<ApplicationContext, String> servletNames = new IdentityHashMap<>();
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
                TreeSet<String> names = new TreeSet<>();
                while (attributes.hasMoreElements()) names.add(attributes.nextElement());
                for (String name : names) {
                    if (!name.startsWith(FrameworkServlet.SERVLET_CONTEXT_PREFIX)) continue;
                    Object value = servletContext.getAttribute(name);
                    if (value instanceof WebApplicationContext child && isActive(child)) {
                        String servletName = name.substring(FrameworkServlet.SERVLET_CONTEXT_PREFIX.length());
                        String priorName = servletNames.get(child);
                        if (priorName == null || servletName.compareTo(priorName) < 0) {
                            servletNames.put(child, servletName);
                        }
                        addHierarchy(child, contexts, seen);
                    }
                }
            } catch (RuntimeException exception) {
                complete = false;
            }
        }
        return new Inventory(List.copyOf(contexts), complete, Map.copyOf(servletNames));
    }

    static String mappingName(Inventory inventory, ApplicationContext root, ApplicationContext owner, String beanName) {
        if (root == owner) return beanName;
        return contextScope(inventory, owner) + ":" + beanName;
    }

    static String contextScope(Inventory inventory, ApplicationContext owner) {
        String scope = RuntimeData.contextScope(owner);
        long matchingContexts = inventory.contexts().stream()
                .filter(context -> RuntimeData.contextScope(context).equals(scope)).count();
        if (matchingContexts < 2) return scope;
        String servletName = inventory.servletNames().get(owner);
        return servletName == null ? scope + "@servlet=UNKNOWN" : scope + "@servlet=" + servletName;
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

    record Inventory(List<ApplicationContext> contexts, boolean complete, Map<ApplicationContext, String> servletNames) {
    }
}
