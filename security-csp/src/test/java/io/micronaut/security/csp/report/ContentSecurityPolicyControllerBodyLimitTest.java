/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.security.csp.report;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.csp.report.ContentSecurityPolicyController.ReportStream;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that the report controller bounds the bytes it receives for a request, and not only the
 * bytes it parses, also when the server would accept a larger body.
 */
@Property(name = "spec.name", value = ContentSecurityPolicyControllerBodyLimitTest.SPEC_NAME)
@Property(name = "micronaut.security.csp.report-to.enabled", value = "true")
@Property(name = "micronaut.server.max-request-size", value = "16MB")
@MicronautTest
class ContentSecurityPolicyControllerBodyLimitTest {
    static final String SPEC_NAME = "ContentSecurityPolicyControllerBodyLimitTest";
    private static final String CSP_HASH_BATCH = """
        [{"type": "csp-hash", "age": 1, "url": "https://example.com/", "user_agent": "Example Browser", "body": {"hash": "sha256-example"}}]""";

    @Inject
    EmbeddedServer server;

    @Inject
    BatchListener listener;

    @BeforeEach
    void resetTheListener() {
        listener.batches.clear();
    }

    @Test
    void rejectsAChunkedBodyOverTheLimitBeforeTheClientFinishesSendingIt() throws IOException {
        try (Socket socket = ReportDeliverySockets.connect(server)) {
            ReportDeliverySockets.sendUnterminatedChunkOverTheLimit(server, socket);

            assertEquals("HTTP/1.1 400 Bad Request", ReportDeliverySockets.finalStatusLine(socket));
        }
        assertEquals(List.of(), listener.batches);
    }

    @Test
    void rejectsADeclaredLengthOverTheLimitWithoutReadingTheBody() throws IOException {
        try (Socket socket = ReportDeliverySockets.connect(server)) {
            OutputStream out = socket.getOutputStream();
            out.write(ReportDeliverySockets.headers(server, "Content-Length: " + (ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES + 1),
                "Expect: 100-continue"));
            out.flush();
            // The body is never sent: a server that buffered it before the controller ran would wait
            // for it until the read times out.

            assertEquals("HTTP/1.1 400 Bad Request", ReportDeliverySockets.finalStatusLine(socket));
        }
        assertEquals(List.of(), listener.batches);
    }

    @Test
    void acceptsAChunkedBatchWithinTheLimit() throws IOException {
        try (Socket socket = ReportDeliverySockets.connect(server)) {
            OutputStream out = socket.getOutputStream();
            byte[] batch = CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8);
            out.write(ReportDeliverySockets.headers(server, "Transfer-Encoding: chunked"));
            out.write((Integer.toHexString(batch.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
            out.write(batch);
            out.write("\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();

            assertEquals("HTTP/1.1 204 No Content", ReportDeliverySockets.finalStatusLine(socket));
        }
        assertEquals(1, listener.batches.size());
    }

    @Test
    void rejectsADeclaredLengthOverTheLimitWithoutReadingTheBoundBody() {
        CountingInputStream body = new CountingInputStream(CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8));
        MutableHttpRequest<?> request = delivery(null);
        request.getHeaders().add(HttpHeaders.CONTENT_LENGTH, String.valueOf(ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES + 1));

        HttpResponse<?> response = controller().report(request, new ReportStream(body));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertEquals(0, body.read, "a body that declares more than the limit is not read");
        assertTrue(body.closed, "the rest of a rejected body is discarded");
        assertEquals(List.of(), listener.batches);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1})
    void countsTrailingWhitespaceAgainstTheBodyLimit(int excessBytes) {
        byte[] bytes = new byte[ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES + excessBytes];
        Arrays.fill(bytes, (byte) ' ');
        byte[] batch = CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(batch, 0, bytes, 0, batch.length);

        HttpResponse<?> response = controller().report(delivery(null), new ReportStream(new ByteArrayInputStream(bytes)));

        assertEquals(excessBytes == 0 ? HttpStatus.NO_CONTENT : HttpStatus.BAD_REQUEST, response.getStatus());
        assertEquals(excessBytes == 0 ? 1 : 0, listener.batches.size());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16384})
    void rejectsTrailingContentBeforeDeliveringAnyReports(int padding) {
        byte[] bytes = (CSP_HASH_BATCH + " ".repeat(padding) + "[]").getBytes(StandardCharsets.UTF_8);

        HttpResponse<?> response = controller().report(delivery(null), new ReportStream(new ByteArrayInputStream(bytes)));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertEquals(List.of(), listener.batches);
    }

    @Test
    void stopsReadingTheBoundBodyAtTheLimit() {
        // A valid, empty batch padded with whitespace: only the limit rejects it.
        byte[] bytes = new byte[ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES * 2];
        Arrays.fill(bytes, (byte) ' ');
        bytes[0] = '[';
        bytes[bytes.length - 1] = ']';
        CountingInputStream body = new CountingInputStream(bytes);

        HttpResponse<?> response = controller().report(delivery(null), new ReportStream(body));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertEquals(ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES + 1, body.read);
        assertTrue(body.closed, "the rest of a rejected body is discarded");
        assertEquals(List.of(), listener.batches);
    }

    @Test
    void readsTheBodyOfARequestForWhichTheServerBindsNoStream() {
        HttpResponse<?> response = controller().report(delivery(CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8)), null);

        assertEquals(HttpStatus.NO_CONTENT, response.getStatus());
        assertEquals(1, listener.batches.size());
    }

    @Test
    void rejectsARequestWithoutABodyWithoutLoggingIt() {
        List<ILoggingEvent> logged = logged(() -> {
            HttpResponse<?> response = controller().report(delivery(null), null);
            assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        });

        assertEquals(List.of(), listener.batches);
        assertEquals(List.of(), logged, "an empty body is not a valid batch, so its rejection is not logged");
    }

    @Test
    void logsOnceTheRejectionOfARequestThatDeclaresABodyThatCannotBeRead() {
        ContentSecurityPolicyController controller = controller();
        List<ILoggingEvent> logged = logged(() -> {
            MutableHttpRequest<?> withLength = delivery(null).body(new Object());
            withLength.getHeaders().add(HttpHeaders.CONTENT_LENGTH, "10");
            assertEquals(HttpStatus.BAD_REQUEST, controller.report(withLength, null).getStatus());
            MutableHttpRequest<?> chunked = delivery(null).body(new Object());
            chunked.getHeaders().add(HttpHeaders.TRANSFER_ENCODING, "chunked");
            assertEquals(HttpStatus.BAD_REQUEST, controller.report(chunked, null).getStatus());
        });

        assertEquals(List.of(), listener.batches);
        assertEquals(1, logged.size(), "a delivery whose body cannot be read is logged once, not silently rejected");
        assertEquals(Level.WARN, logged.get(0).getLevel());
    }

    private ContentSecurityPolicyController controller() {
        return new ContentSecurityPolicyController(listener,
            new ContentSecurityPolicyReportBodyReader(server.getApplicationContext().getBean(JsonMapper.class)));
    }

    private static MutableHttpRequest<?> delivery(byte[] body) {
        return HttpRequest.POST(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH, body)
            .contentType(ContentSecurityPolicyController.APPLICATION_REPORTS_JSON);
    }

    private static List<ILoggingEvent> logged(Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(ContentSecurityPolicyController.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            action.run();
        } finally {
            logger.detachAppender(appender);
        }
        return appender.list;
    }

    /**
     * Counts the bytes read from it and whether it was closed.
     */
    private static final class CountingInputStream extends ByteArrayInputStream {
        private int read;
        private boolean closed;

        CountingInputStream(byte[] bytes) {
            super(bytes);
        }

        @Override
        public synchronized int read() {
            int b = super.read();
            if (b != -1) {
                read++;
            }
            return b;
        }

        @Override
        public synchronized int read(byte[] b, int off, int len) {
            int count = super.read(b, off, len);
            if (count > 0) {
                read += count;
            }
            return count;
        }

        @Override
        public void close() throws IOException {
            closed = true;
            super.close();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class BatchListener implements ContentSecurityPolicyReportHandler {
        private final List<List<ContentSecurityPolicyReport>> batches = new CopyOnWriteArrayList<>();

        @Override
        public void handle(List<ContentSecurityPolicyReport> reports, HttpRequest<?> request) {
            batches.add(reports);
        }
    }
}
