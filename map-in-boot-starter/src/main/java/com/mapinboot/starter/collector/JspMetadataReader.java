package com.mapinboot.starter.collector;

import jakarta.servlet.ServletContext;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

// 접근 가능한 JSP에서 제한된 Scope 및 흐름 선언만 읽는 메타데이터 판독기
final class JspMetadataReader {
    private static final int MAX_RESOURCE_BYTES = 64 * 1024;
    private static final List<String> JSP_SCOPES = List.of("page", "request", "session", "application");

    private JspMetadataReader() {
    }

    static Result read(ServletContext servletContext, String resourcePath) {
        byte[] bytes;
        try (InputStream stream = servletContext.getResourceAsStream(resourcePath)) {
            if (stream == null) return new Result("UNAVAILABLE", List.of(), List.of(), List.of());
            bytes = stream.readNBytes(MAX_RESOURCE_BYTES + 1);
        } catch (IOException | RuntimeException exception) {
            return new Result("UNAVAILABLE", List.of(), List.of(), List.of());
        }
        if (bytes.length > MAX_RESOURCE_BYTES) {
            return new Result("TOO_LARGE", List.of(), List.of(), List.of());
        }
        return new Parser(new String(bytes, StandardCharsets.UTF_8), resourcePath).parse();
    }

    static Result read(ServletContext servletContext, String resourcePath,
                       Map<ServletContext, Map<String, Result>> executionCache) {
        Map<String, Result> byPath = executionCache.computeIfAbsent(servletContext, ignored -> new TreeMap<>());
        Result cached = byPath.get(resourcePath);
        if (cached != null) return cached;
        Result result = read(servletContext, resourcePath);
        if (!"UNAVAILABLE".equals(result.status())) byPath.put(resourcePath, result);
        return result;
    }

    private static final class Parser {
        private final String source;
        private final String resourcePath;
        private final List<UseBean> useBeans = new ArrayList<>();
        private final List<Reference> includes = new ArrayList<>();
        private final List<Reference> forwards = new ArrayList<>();
        private int offset;
        private boolean malformed;

        private Parser(String source, String resourcePath) {
            this.source = source;
            this.resourcePath = resourcePath;
        }

        private Result parse() {
            while (offset < source.length()) {
                if (startsWith("<%--")) {
                    if (!skipUntil("--%>", 4)) break;
                } else if (startsWith("<!--")) {
                    if (!skipUntil("-->", 4)) break;
                } else if (startsWith("<%@")) {
                    readDirective();
                } else if (startsWith("<%")) {
                    if (!skipUntil("%>", 2)) break;
                } else if (startsTag("<jsp:useBean")) {
                    readJspTag("<jsp:useBean", "USE_BEAN");
                } else if (startsTag("<jsp:include")) {
                    readJspTag("<jsp:include", "INCLUDE");
                } else if (startsTag("<jsp:forward")) {
                    readJspTag("<jsp:forward", "FORWARD");
                } else {
                    offset++;
                }
            }
            return new Result(malformed ? "MALFORMED" : "READ",
                    List.copyOf(useBeans), List.copyOf(includes), List.copyOf(forwards));
        }

        private void readDirective() {
            int end = tagEnd(offset + 3);
            if (end < 0) {
                malformed = true;
                offset = source.length();
                return;
            }
            String body = source.substring(offset + 3, end).stripLeading();
            if (wordAt(body, "include")) {
                Map<String, String> attributes = attributes(body.substring("include".length()));
                includes.add(reference("STATIC_INCLUDE", attributes.get("file")));
            }
            offset = end + 1;
        }

        private void readJspTag(String tagName, String kind) {
            int end = tagEnd(offset + tagName.length());
            if (end < 0) {
                malformed = true;
                offset = source.length();
                return;
            }
            Map<String, String> attributes = attributes(source.substring(offset + tagName.length(), end));
            if ("USE_BEAN".equals(kind)) {
                useBeans.add(useBean(attributes, useBeans.size()));
            } else if ("INCLUDE".equals(kind)) {
                includes.add(reference("JSP_INCLUDE", attributes.get("page")));
            } else {
                forwards.add(reference("JSP_FORWARD", attributes.get("page")));
            }
            offset = end + 1;
        }

        private UseBean useBean(Map<String, String> attributes, int occurrence) {
            String id = attributes.get("id");
            String className = literal(attributes.get("class")) ? attributes.get("class") : null;
            String typeName = literal(attributes.get("type")) ? attributes.get("type") : null;
            if (id == null) malformed = true;
            boolean dynamicName = id != null && !literal(id);
            String scopeValue = attributes.get("scope");
            boolean defaultScope = scopeValue == null;
            boolean knownScope = defaultScope || literal(scopeValue) && JSP_SCOPES.contains(scopeValue);
            String scope = knownScope ? defaultScope ? "page" : scopeValue : "UNKNOWN";
            String creationCondition = attributes.containsKey("class")
                    ? className == null ? "UNKNOWN" : "LOOKUP_OR_CREATE_IF_ABSENT"
                    : typeName == null ? "UNKNOWN" : "LOOKUP_ONLY";
            return new UseBean(occurrence, id == null || dynamicName ? "UNKNOWN" : id,
                    id == null ? "MISSING" : dynamicName ? "DYNAMIC_OR_UNRESOLVED" : "LITERAL",
                    className, typeName, scope,
                    knownScope ? defaultScope ? "DEFAULT_SCOPE" : "EXPLICIT_SCOPE" : "UNKNOWN",
                    creationCondition);
        }

        private Reference reference(String kind, String target) {
            if (!literal(target)) return new Reference(kind, "UNKNOWN", "DYNAMIC_OR_UNRESOLVED");
            String normalized = normalizePath(resourcePath, target);
            return normalized == null ? new Reference(kind, "UNKNOWN", "UNRESOLVED")
                    : new Reference(kind, normalized, "LITERAL");
        }

        private boolean skipUntil(String terminator, int prefixLength) {
            int end = source.indexOf(terminator, offset + prefixLength);
            if (end < 0) {
                malformed = true;
                offset = source.length();
                return false;
            }
            offset = end + terminator.length();
            return true;
        }

        private int tagEnd(int start) {
            char quote = 0;
            for (int index = start; index < source.length(); index++) {
                char current = source.charAt(index);
                if (quote != 0) {
                    if (current == quote) quote = 0;
                } else if (current == '\'' || current == '"') {
                    quote = current;
                } else if (current == '>') {
                    return index;
                }
            }
            return -1;
        }

        private Map<String, String> attributes(String text) {
            Map<String, String> result = new TreeMap<>();
            int index = 0;
            while (index < text.length()) {
                while (index < text.length() && (Character.isWhitespace(text.charAt(index))
                        || text.charAt(index) == '/')) index++;
                int nameStart = index;
                while (index < text.length() && isAttributeName(text.charAt(index))) index++;
                if (index == nameStart) {
                    index++;
                    continue;
                }
                String name = text.substring(nameStart, index);
                while (index < text.length() && Character.isWhitespace(text.charAt(index))) index++;
                if (index >= text.length() || text.charAt(index) != '=') continue;
                index++;
                while (index < text.length() && Character.isWhitespace(text.charAt(index))) index++;
                if (index >= text.length()) break;
                char quote = text.charAt(index);
                if (quote == '\'' || quote == '"') {
                    int valueStart = ++index;
                    while (index < text.length() && text.charAt(index) != quote) index++;
                    if (index >= text.length()) break;
                    result.putIfAbsent(name, text.substring(valueStart, index));
                    index++;
                } else {
                    int valueStart = index;
                    while (index < text.length() && !Character.isWhitespace(text.charAt(index))
                            && text.charAt(index) != '/') index++;
                    result.putIfAbsent(name, text.substring(valueStart, index));
                }
            }
            return result;
        }

        private boolean startsWith(String value) {
            return source.startsWith(value, offset);
        }

        private boolean startsTag(String tagName) {
            return startsWith(tagName) && tagBoundary(offset + tagName.length());
        }

        private boolean tagBoundary(int index) {
            return index >= source.length() || Character.isWhitespace(source.charAt(index))
                    || source.charAt(index) == '>' || source.charAt(index) == '/';
        }
    }

    private static String normalizePath(String resourcePath, String target) {
        if (target.contains("?") || target.contains("#") || target.contains("\\") || target.contains("%")) {
            return null;
        }
        String combined;
        if (target.startsWith("/")) {
            combined = target;
        } else {
            int slash = resourcePath.lastIndexOf('/');
            combined = (slash < 0 ? "/" : resourcePath.substring(0, slash + 1)) + target;
        }
        List<String> segments = new ArrayList<>();
        for (String segment : combined.split("/")) {
            if (segment.isBlank()) continue;
            if (".".equals(segment) || "..".equals(segment)) return null;
            segments.add(segment);
        }
        return "/" + String.join("/", segments);
    }

    private static boolean literal(String value) {
        return value != null && !value.isBlank() && !value.contains("${") && !value.contains("#{")
                && !value.contains("<%") && !value.contains("&") && !value.contains("\uFFFD");
    }

    private static boolean isAttributeName(char value) {
        return Character.isLetterOrDigit(value) || value == '_' || value == '-' || value == ':' || value == '.';
    }

    private static boolean wordAt(String value, String word) {
        return value.startsWith(word) && (value.length() == word.length()
                || Character.isWhitespace(value.charAt(word.length())));
    }

    record UseBean(int occurrence, String id, String nameStatus, String className, String typeName, String scope,
                   String scopeSource, String creationCondition) {
    }

    record Reference(String kind, String path, String status) {
    }

    record Result(String status, List<UseBean> useBeans, List<Reference> includes, List<Reference> forwards) {
    }
}
