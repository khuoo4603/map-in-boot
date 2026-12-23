package com.mapinboot.starter.collector;

import jakarta.servlet.ServletContext;
import java.lang.reflect.Array;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import org.springframework.context.ApplicationContext;

// 임베디드 Tomcat의 공개 컨테이너 메타데이터 접근
final class ServletContainerMetadata {
    private ServletContainerMetadata() {
    }

    static Object findTomcatContext(ApplicationContext applicationContext, ServletContext servletContext)
            throws ReflectiveOperationException {
        Method webServerMethod;
        try {
            webServerMethod = applicationContext.getClass().getMethod("getWebServer");
        } catch (NoSuchMethodException exception) {
            return null;
        }
        Object webServer = invoke(applicationContext, webServerMethod);
        if (webServer == null || !webServer.getClass().getName().contains("TomcatWebServer")) return null;
        Object tomcat = invoke(webServer, "getTomcat");
        Object server = invoke(tomcat, "getServer");
        for (Object service : array(invoke(server, "findServices"))) {
            Object engine = invoke(service, "getContainer");
            if (engine == null) continue;
            for (Object host : array(invoke(engine, "findChildren"))) {
                for (Object context : array(invoke(host, "findChildren"))) {
                    if (invoke(context, "getServletContext") == servletContext) return context;
                }
            }
        }
        return null;
    }

    static Object invoke(Object target, String methodName) throws ReflectiveOperationException {
        if (target == null) throw new NoSuchMethodException(methodName);
        return invoke(target, target.getClass().getMethod(methodName));
    }

    private static Object invoke(Object target, Method method) throws ReflectiveOperationException {
        try {
            return method.invoke(target);
        } catch (InvocationTargetException exception) {
            Throwable cause = exception.getCause();
            if (cause instanceof RuntimeException runtimeException) throw runtimeException;
            throw new ReflectiveOperationException("Servlet Container metadata accessor failed", cause);
        }
    }

    static Object[] array(Object value) {
        if (value == null || !value.getClass().isArray()) return new Object[0];
        int length = Array.getLength(value);
        Object[] items = new Object[length];
        for (int index = 0; index < length; index++) items[index] = Array.get(value, index);
        return items;
    }

    static List<String> strings(Object value) {
        Collection<?> values;
        if (value instanceof Collection<?> collection) {
            values = collection;
        } else {
            values = List.of(array(value));
        }
        List<String> result = new ArrayList<>(values.size());
        for (Object item : values) if (item != null) result.add(item.toString());
        return result.stream().distinct().sorted().toList();
    }
}
