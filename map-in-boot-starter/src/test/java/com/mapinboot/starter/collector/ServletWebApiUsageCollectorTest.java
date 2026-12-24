package com.mapinboot.starter.collector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.mapinboot.core.collection.AbstractCollectorAdapter;
import com.mapinboot.core.collection.CollectionProvider;
import com.mapinboot.core.collection.model.CollectionContext;
import com.mapinboot.core.collection.model.CollectionResult;
import com.mapinboot.core.common.MapInBootConstants;
import com.mapinboot.core.common.status.AnalysisStatus;
import com.mapinboot.core.evidence.Fact;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.springframework.mock.web.MockServletContext;
import org.springframework.web.context.support.GenericWebApplicationContext;
import org.springframework.web.servlet.FrameworkServlet;

class ServletWebApiUsageCollectorTest {
    private static final String TYPE_NAME = "fixture.LoaderProbe";
    private static final String COLLISION_TYPE_NAME = "fixture.RedirectProbe";

    @Test
    void scansSameNameTypesFromTheirOwnerLoadersWithoutInitializingOrDroppingDuplicates() {
        MockServletContext servletContext = new MockServletContext();
        try (GenericWebApplicationContext root = context("root", servletContext, getClass().getClassLoader());
             GenericWebApplicationContext alpha = context("alpha", servletContext,
                     new ResourceClassLoader(getClass().getClassLoader(), bytecode(false)));
             GenericWebApplicationContext beta = context("beta", servletContext,
                     new ResourceClassLoader(getClass().getClassLoader(), bytecode(true)));
             GenericWebApplicationContext broken = context("broken", servletContext,
                     new ResourceClassLoader(getClass().getClassLoader(), bytecode(false), false))) {
            alpha.setParent(root);
            beta.setParent(root);
            broken.setParent(root);
            root.refresh();
            alpha.refresh();
            beta.refresh();
            broken.refresh();
            servletContext.setAttribute(FrameworkServlet.SERVLET_CONTEXT_PREFIX + "alpha", alpha);
            servletContext.setAttribute(FrameworkServlet.SERVLET_CONTEXT_PREFIX + "beta", beta);
            servletContext.setAttribute(FrameworkServlet.SERVLET_CONTEXT_PREFIX + "broken", broken);

            ClassLoader alphaLoader = alpha.getClassLoader();
            ClassLoader betaLoader = beta.getClassLoader();
            Class<?> alphaType = load(alphaLoader);
            Class<?> betaType = load(betaLoader);
            assertEquals(TYPE_NAME, alphaType.getName());
            assertEquals(TYPE_NAME, betaType.getName());
            assertTrue(alphaType != betaType);

            MvcContextInventory.Inventory inventory = MvcContextInventory.find(root);
            List<Fact> registrations = List.of(
                    registration("alpha-1", MvcContextInventory.contextScope(inventory, alpha)),
                    registration("alpha-2", MvcContextInventory.contextScope(inventory, alpha)),
                    registration("beta-1", MvcContextInventory.contextScope(inventory, beta)));

            ServletWebApiUsageCollector collector = new ServletWebApiUsageCollector();
            ServletWebApiUsageCollector.Result first = collector.collect(
                    "loader-test", MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION,
                    root, registrations);
            ServletWebApiUsageCollector.Result repeat = collector.collect(
                    "loader-test", MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION,
                    root, registrations);

            assertTrue(first.facts().stream().anyMatch(fact -> "SESSION_ACQUIRE_NO_CREATE"
                    .equals(fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))));
            assertTrue(first.facts().stream().anyMatch(fact -> "SESSION_ACQUIRE_CREATE_CAPABLE"
                    .equals(fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))));
            assertFalse(first.partial());
            assertTrue(first.diagnostics().isEmpty());
            assertEquals(first.facts().stream().map(Fact::id).sorted().toList(),
                    repeat.facts().stream().map(Fact::id).sorted().toList());
            assertEquals(1, first.facts().stream().filter(fact -> "SESSION_ACQUIRE_NO_CREATE"
                    .equals(fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))).count());
            assertEquals(2, resourceLoader(alphaLoader).opens().get());
            assertEquals(2, resourceLoader(betaLoader).opens().get());

            ServletWebApiUsageCollector.Result unreadable = collector.collect("loader-test",
                    MapInBootConstants.AdapterId.STARTER_SERVLET_FILTER, root,
                    List.of(registration("broken", MvcContextInventory.contextScope(inventory, broken))));
            assertTrue(unreadable.partial());
            assertEquals(MapInBootConstants.AdapterId.STARTER_SERVLET_FILTER,
                    unreadable.diagnostics().get(0).adapterId());
            assertEquals(1, resourceLoader(broken.getClassLoader()).opens().get());

            ServletWebApiUsageCollector.Result unresolved = collector.collect("loader-test",
                    MapInBootConstants.AdapterId.STARTER_SERVLET_REGISTRATION, root,
                    List.of(registration("unknown-owner", "missing-context")));
            assertTrue(unresolved.partial());
            assertEquals(MapInBootConstants.AdapterId.STARTER_SERVLET_REGISTRATION,
                    unresolved.diagnostics().get(0).adapterId());
        }
    }

    @Test
    void sameStableCallIdWithDifferentDefinitionsIsReportedPartialByProvider() {
        MockServletContext servletContext = new MockServletContext();
        try (GenericWebApplicationContext root = context("root", servletContext, getClass().getClassLoader());
             GenericWebApplicationContext literal = context("literal", servletContext,
                     new RedirectClassLoader(getClass().getClassLoader(), false));
             GenericWebApplicationContext dynamic = context("dynamic", servletContext,
                     new RedirectClassLoader(getClass().getClassLoader(), true))) {
            literal.setParent(root);
            dynamic.setParent(root);
            root.refresh();
            literal.refresh();
            dynamic.refresh();
            servletContext.setAttribute(FrameworkServlet.SERVLET_CONTEXT_PREFIX + "literal", literal);
            servletContext.setAttribute(FrameworkServlet.SERVLET_CONTEXT_PREFIX + "dynamic", dynamic);
            MvcContextInventory.Inventory inventory = MvcContextInventory.find(root);
            List<Fact> registrations = List.of(
                    registration(COLLISION_TYPE_NAME, "literal", MvcContextInventory.contextScope(inventory, literal)),
                    registration(COLLISION_TYPE_NAME, "dynamic", MvcContextInventory.contextScope(inventory, dynamic)));
            ServletWebApiUsageCollector.Result result = new ServletWebApiUsageCollector().collect("collision-test",
                    MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION, root, registrations);
            List<Fact> redirectFacts = result.facts().stream().filter(fact -> "REDIRECT_POSSIBLE"
                    .equals(fact.attributes().get(MapInBootConstants.FactAttribute.OPERATION))).toList();

            assertEquals(2, redirectFacts.size());
            assertEquals(1, redirectFacts.stream().map(Fact::id).distinct().count());
            assertEquals(Set.of("UNSUPPORTED_LITERAL", "DYNAMIC_OR_UNRESOLVED"), redirectFacts.stream()
                    .map(fact -> fact.attributes().get(MapInBootConstants.FrameworkObjectAttribute.TARGET_STATUS))
                    .collect(java.util.stream.Collectors.toSet()));

            AbstractCollectorAdapter adapter = new AbstractCollectorAdapter(
                    MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION, "loader collision",
                    Set.of(MapInBootConstants.FactType.FRAMEWORK_OBJECT)) {
                @Override
                public CollectionResult collect(CollectionContext context) {
                    return new CollectionResult(id(), result.facts(), result.evidence(),
                            result.partial() ? AnalysisStatus.PARTIAL : AnalysisStatus.READY, result.diagnostics());
                }
            };
            var report = new CollectionProvider().execute(
                    new CollectionContext(root, "collision-test", "instance"), List.of(adapter));

            assertEquals(AnalysisStatus.PARTIAL, report.statusByAdapter().get(adapter.id()));
            assertTrue(report.diagnostics().stream().anyMatch(diagnostic -> diagnostic.summary().contains("Fact ID 충돌")));
        }
    }

    @Test
    void incompleteContextInventoryCannotProduceReadyWebUsage() {
        AtomicBoolean unavailable = new AtomicBoolean();
        MockServletContext servletContext = new MockServletContext() {
            @Override
            public java.util.Enumeration<String> getAttributeNames() {
                if (unavailable.get()) throw new IllegalStateException("inventory unavailable");
                return super.getAttributeNames();
            }
        };
        try (GenericWebApplicationContext root = context("root", servletContext, getClass().getClassLoader())) {
            root.refresh();
            unavailable.set(true);
            ServletWebApiUsageCollector.Result result = new ServletWebApiUsageCollector().collect("inventory-test",
                    MapInBootConstants.AdapterId.STARTER_BEAN_REGISTRATION, root,
                    List.of(registration("root-bean", "unresolved-child-owner")));

            assertTrue(result.partial());
            assertTrue(result.diagnostics().stream().anyMatch(diagnostic ->
                    diagnostic.summary().contains("소유 Context 확인 불가")));
        }
    }

    private GenericWebApplicationContext context(String id, MockServletContext servletContext, ClassLoader loader) {
        GenericWebApplicationContext context = new GenericWebApplicationContext();
        context.setId(id);
        context.setServletContext(servletContext);
        context.setClassLoader(loader);
        return context;
    }

    private Class<?> load(ClassLoader loader) {
        try {
            return Class.forName(TYPE_NAME, false, loader);
        } catch (ClassNotFoundException exception) {
            throw new AssertionError(exception);
        }
    }

    private ResourceClassLoader resourceLoader(ClassLoader loader) {
        return (ResourceClassLoader) loader;
    }

    private Fact registration(String subject, String ownerContextId) {
        return registration(TYPE_NAME, subject, ownerContextId);
    }

    private Fact registration(String typeName, String subject, String ownerContextId) {
        return new Fact(subject, MapInBootConstants.FactType.FRAMEWORK_OBJECT, subject,
                Map.of(MapInBootConstants.FactAttribute.OBJECT_KIND,
                        MapInBootConstants.FrameworkObjectKind.BEAN_REGISTRATION,
                        MapInBootConstants.FrameworkObjectAttribute.INFRASTRUCTURE_KIND, "APPLICATION",
                        MapInBootConstants.FrameworkObjectAttribute.OWNER_CONTEXT_ID, ownerContextId,
                        MapInBootConstants.FrameworkObjectAttribute.TARGET_TYPE, typeName), List.of());
    }

    private byte[] bytecode(boolean createSession) {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, TYPE_NAME.replace('.', '/'), null,
                "java/lang/Object", null);
        MethodVisitor initializer = writer.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        initializer.visitCode();
        initializer.visitTypeInsn(Opcodes.NEW, "java/lang/AssertionError");
        initializer.visitInsn(Opcodes.DUP);
        initializer.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/AssertionError", "<init>", "()V", false);
        initializer.visitInsn(Opcodes.ATHROW);
        initializer.visitMaxs(0, 0);
        initializer.visitEnd();

        MethodVisitor method = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "handle",
                "(Ljakarta/servlet/http/HttpServletRequest;)V", null, null);
        method.visitCode();
        method.visitVarInsn(Opcodes.ALOAD, 0);
        method.visitInsn(createSession ? Opcodes.ICONST_1 : Opcodes.ICONST_0);
        method.visitMethodInsn(Opcodes.INVOKEINTERFACE, "jakarta/servlet/http/HttpServletRequest", "getSession",
                "(Z)Ljakarta/servlet/http/HttpSession;", true);
        method.visitInsn(Opcodes.POP);
        method.visitInsn(Opcodes.RETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static final class ResourceClassLoader extends ClassLoader {
        private final byte[] bytecode;
        private final boolean resourceReadable;
        private final AtomicInteger opens = new AtomicInteger();

        private ResourceClassLoader(ClassLoader parent, byte[] bytecode) {
            this(parent, bytecode, true);
        }

        private ResourceClassLoader(ClassLoader parent, byte[] bytecode, boolean resourceReadable) {
            super(parent);
            this.bytecode = bytecode;
            this.resourceReadable = resourceReadable;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            if (!TYPE_NAME.equals(name)) throw new ClassNotFoundException(name);
            return defineClass(name, bytecode, 0, bytecode.length);
        }

        @Override
        public InputStream getResourceAsStream(String name) {
            if ((TYPE_NAME.replace('.', '/') + ".class").equals(name)) {
                opens.incrementAndGet();
                return resourceReadable ? new ByteArrayInputStream(bytecode) : null;
            }
            return super.getResourceAsStream(name);
        }

        private AtomicInteger opens() {
            return opens;
        }
    }

    private byte[] redirectBytecode(boolean dynamic) {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, COLLISION_TYPE_NAME.replace('.', '/'), null,
                "java/lang/Object", null);
        MethodVisitor initializer = writer.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        initializer.visitCode();
        initializer.visitTypeInsn(Opcodes.NEW, "java/lang/AssertionError");
        initializer.visitInsn(Opcodes.DUP);
        initializer.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/AssertionError", "<init>", "()V", false);
        initializer.visitInsn(Opcodes.ATHROW);
        initializer.visitMaxs(0, 0);
        initializer.visitEnd();
        MethodVisitor method = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "handle",
                "(Ljakarta/servlet/http/HttpServletResponse;Ljava/lang/String;)V", null, null);
        method.visitCode();
        method.visitVarInsn(Opcodes.ALOAD, 0);
        if (dynamic) method.visitVarInsn(Opcodes.ALOAD, 1);
        else method.visitLdcInsn("bad target [");
        method.visitMethodInsn(Opcodes.INVOKEINTERFACE, "jakarta/servlet/http/HttpServletResponse", "sendRedirect",
                "(Ljava/lang/String;)V", true);
        method.visitInsn(Opcodes.RETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private final class RedirectClassLoader extends ClassLoader {
        private final boolean dynamic;

        private RedirectClassLoader(ClassLoader parent, boolean dynamic) {
            super(parent);
            this.dynamic = dynamic;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            if (!COLLISION_TYPE_NAME.equals(name)) throw new ClassNotFoundException(name);
            byte[] bytes = redirectBytecode(dynamic);
            return defineClass(name, bytes, 0, bytes.length);
        }

        @Override
        public InputStream getResourceAsStream(String name) {
            if (!(COLLISION_TYPE_NAME.replace('.', '/') + ".class").equals(name)) {
                return super.getResourceAsStream(name);
            }
            return new ByteArrayInputStream(redirectBytecode(dynamic));
        }
    }
}
