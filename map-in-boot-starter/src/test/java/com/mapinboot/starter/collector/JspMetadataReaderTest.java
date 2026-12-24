package com.mapinboot.starter.collector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.servlet.ServletContext;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockServletContext;

class JspMetadataReaderTest {
    private static final String PATH = "/WEB-INF/jsp/fixture.jsp";
    private static final String CONTENT = "<jsp:useBean id=\"viewBean\" class=\"fixture.Bean\"/>"
            + "<jsp:include page=\"part.jsp\"/>private-template-value";

    @Test
    void reusesParsedResultByServletContextAndPathAndClosesTheResource() {
        TrackingServletContext firstContext = new TrackingServletContext(CONTENT.getBytes(StandardCharsets.UTF_8));
        TrackingServletContext secondContext = new TrackingServletContext(CONTENT.getBytes(StandardCharsets.UTF_8));
        Map<ServletContext, Map<String, JspMetadataReader.Result>> cache = new IdentityHashMap<>();

        JspMetadataReader.Result first = JspMetadataReader.read(firstContext, PATH, cache);
        JspMetadataReader.Result repeated = JspMetadataReader.read(firstContext, PATH, cache);
        JspMetadataReader.Result otherContext = JspMetadataReader.read(secondContext, PATH, cache);

        assertSame(first, repeated);
        assertEquals(1, firstContext.opens().get());
        assertEquals(1, secondContext.opens().get());
        assertTrue(firstContext.lastStream().closed);
        assertEquals("READ", first.status());
        assertEquals("viewBean", first.useBeans().get(0).id());
        assertEquals("/WEB-INF/jsp/part.jsp", first.includes().get(0).path());
        assertFalse(first.toString().contains("private-template-value"));
        assertEquals(first, otherContext);

        JspMetadataReader.read(firstContext, PATH,
                new IdentityHashMap<ServletContext, Map<String, JspMetadataReader.Result>>());
        assertEquals(2, firstContext.opens().get(), "다음 실행은 새 메타데이터를 읽어야 합니다.");
    }

    @Test
    void unavailableResourcesAreRetriedAndOversizeResultsAreReused() {
        TrackingServletContext missing = new TrackingServletContext(null);
        Map<ServletContext, Map<String, JspMetadataReader.Result>> cache = new IdentityHashMap<>();
        assertEquals("UNAVAILABLE", JspMetadataReader.read(missing, PATH, cache).status());
        assertEquals("UNAVAILABLE", JspMetadataReader.read(missing, PATH, cache).status());
        assertEquals(2, missing.opens().get());

        TrackingServletContext oversized = new TrackingServletContext(new byte[64 * 1024 + 1]);
        JspMetadataReader.Result large = JspMetadataReader.read(oversized, PATH, cache);
        assertEquals("TOO_LARGE", large.status());
        assertSame(large, JspMetadataReader.read(oversized, PATH, cache));
        assertEquals(1, oversized.opens().get());
        assertTrue(oversized.lastStream().closed);
    }

    @Test
    void readErrorsAreNotCachedAsCertainMetadata() {
        TrackingServletContext broken = new TrackingServletContext(new byte[0], true);
        Map<ServletContext, Map<String, JspMetadataReader.Result>> cache = new IdentityHashMap<>();

        assertEquals("UNAVAILABLE", JspMetadataReader.read(broken, PATH, cache).status());
        assertEquals("UNAVAILABLE", JspMetadataReader.read(broken, PATH, cache).status());

        assertEquals(2, broken.opens().get());
    }

    private static final class TrackingServletContext extends MockServletContext {
        private final byte[] content;
        private final boolean failRead;
        private final AtomicInteger opens = new AtomicInteger();
        private TrackingInputStream lastStream;

        private TrackingServletContext(byte[] content) {
            this(content, false);
        }

        private TrackingServletContext(byte[] content, boolean failRead) {
            this.content = content;
            this.failRead = failRead;
        }

        @Override
        public InputStream getResourceAsStream(String path) {
            opens.incrementAndGet();
            if (content == null) return null;
            lastStream = new TrackingInputStream(content, failRead);
            return lastStream;
        }

        private AtomicInteger opens() {
            return opens;
        }

        private TrackingInputStream lastStream() {
            return lastStream;
        }
    }

    private static final class TrackingInputStream extends ByteArrayInputStream {
        private final boolean failRead;
        private boolean closed;

        private TrackingInputStream(byte[] content, boolean failRead) {
            super(content);
            this.failRead = failRead;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) {
            if (failRead) throw new ReadFailure();
            return super.read(buffer, offset, length);
        }

        @Override
        public void close() throws IOException {
            closed = true;
            super.close();
        }
    }

    private static final class ReadFailure extends RuntimeException {
    }
}
