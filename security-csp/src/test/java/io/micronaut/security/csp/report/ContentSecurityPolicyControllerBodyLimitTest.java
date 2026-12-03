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
import io.micronaut.http.HttpRequestWrapper;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpHeaders;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.ServerHttpRequest;
import io.micronaut.http.body.ByteBody;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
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
    private static final int TIMEOUT_MILLIS = 10_000;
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
        try (Socket socket = connect()) {
            OutputStream out = socket.getOutputStream();
            out.write(headers("Transfer-Encoding: chunked"));
            byte[] chunk = new byte[ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES + 1024];
            Arrays.fill(chunk, (byte) ' ');
            chunk[0] = '[';
            out.write((Integer.toHexString(chunk.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
            out.write(chunk);
            out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            // The terminating chunk is never sent: a server that buffered the whole body before the
            // controller ran would wait for it until the read times out.

            assertEquals("HTTP/1.1 400 Bad Request", finalStatusLine(socket));
        }
        assertEquals(List.of(), listener.batches);
    }

    @Test
    void rejectsADeclaredLengthOverTheLimitWithoutReadingTheBody() throws IOException {
        try (Socket socket = connect()) {
            OutputStream out = socket.getOutputStream();
            out.write(headers("Content-Length: " + (ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES + 1), "Expect: 100-continue"));
            out.flush();
            // The body is never sent: a server that buffered it before the controller ran would wait
            // for it until the read times out.

            assertEquals("HTTP/1.1 400 Bad Request", finalStatusLine(socket));
        }
        assertEquals(List.of(), listener.batches);
    }

    @Test
    void acceptsAChunkedBatchWithinTheLimit() throws IOException {
        try (Socket socket = connect()) {
            OutputStream out = socket.getOutputStream();
            byte[] batch = CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8);
            out.write(headers("Transfer-Encoding: chunked"));
            out.write((Integer.toHexString(batch.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
            out.write(batch);
            out.write("\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();

            assertEquals("HTTP/1.1 204 No Content", finalStatusLine(socket));
        }
        assertEquals(1, listener.batches.size());
    }

    @Test
    void streamsTheBodyOfAServerRequestBehindAWrapper() {
        ContentSecurityPolicyController controller = controller();
        ServerRequest request = new ServerRequest(CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8));

        HttpResponse<?> response = controller.report(new HttpRequestWrapper<>(request));

        assertEquals(HttpStatus.NO_CONTENT, response.getStatus());
        assertEquals(1, listener.batches.size());
        assertEquals(1, request.opened, "the body of the unwrapped server request is read");
    }

    @Test
    void rejectsADeclaredLengthOverTheLimitWithoutOpeningTheBodyOfAServerRequest() {
        ContentSecurityPolicyController controller = controller();
        ServerRequest request = new ServerRequest(CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8));
        request.getHeaders().add(HttpHeaders.CONTENT_LENGTH, String.valueOf(ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES + 1));

        HttpResponse<?> response = controller.report(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertEquals(0, request.opened, "a servlet runtime reads a declared body completely when it is opened");
        assertEquals(List.of(), listener.batches);
    }

    @Test
    void readsTheBodyOfTheServerRequestThatTheFilterKeptForAMutatedView() {
        ContentSecurityPolicyController controller = controller();
        ServerRequest serverRequest = new ServerRequest(CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8));
        // A mutable view that is neither the server request nor a wrapper, and has no body of its own.
        MutableHttpRequest<?> view = HttpRequest.POST(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH, (Object) null);
        new ContentSecurityPolicyReportRequestFilter().keepServerRequest(serverRequest);
        view.setAttribute(ContentSecurityPolicyReportRequestFilter.SERVER_REQUEST_ATTRIBUTE,
            serverRequest.getAttribute(ContentSecurityPolicyReportRequestFilter.SERVER_REQUEST_ATTRIBUTE).orElseThrow());

        HttpResponse<?> response = controller.report(view);

        assertEquals(HttpStatus.NO_CONTENT, response.getStatus());
        assertEquals(1, serverRequest.opened);
        assertEquals(1, listener.batches.size());
    }

    @Test
    void keepsNothingForARequestThatIsNotAServerRequest() {
        MutableHttpRequest<?> request = HttpRequest.POST(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH, (Object) null);

        new ContentSecurityPolicyReportRequestFilter().keepServerRequest(request);

        assertTrue(request.getAttribute(ContentSecurityPolicyReportRequestFilter.SERVER_REQUEST_ATTRIBUTE).isEmpty());
    }

    @Test
    void acceptsABodyOfAServerRequestThatFillsTheLimit() {
        ContentSecurityPolicyController controller = controller();
        byte[] body = new byte[ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES];
        Arrays.fill(body, (byte) ' ');
        byte[] batch = CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(batch, 0, body, 0, batch.length);
        ServerRequest request = new ServerRequest(body);

        HttpResponse<?> response = controller.report(request);

        assertEquals(HttpStatus.NO_CONTENT, response.getStatus());
        assertEquals(1, listener.batches.size());
    }

    @Test
    void stopsReadingTheBodyOfAServerRequestAtTheLimit() {
        ContentSecurityPolicyController controller = controller();
        // A valid, empty batch padded with whitespace: only the limit rejects it.
        byte[] body = new byte[ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES * 2];
        Arrays.fill(body, (byte) ' ');
        body[0] = '[';
        body[body.length - 1] = ']';
        ServerRequest request = new ServerRequest(body);

        HttpResponse<?> response = controller.report(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertEquals(List.of(), listener.batches);
    }

    @Test
    void readsTheConvertedBodyOfARequestThatIsNotAServerRequest() {
        ContentSecurityPolicyController controller = new ContentSecurityPolicyController(listener,
            new ContentSecurityPolicyReportBodyReader(server.getApplicationContext().getBean(JsonMapper.class)));

        HttpResponse<?> response = controller.report(HttpRequest.POST(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH,
            CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8)));

        assertEquals(HttpStatus.NO_CONTENT, response.getStatus());
        assertEquals(1, listener.batches.size());
    }

    @Test
    void rejectsARequestWithoutABody() {
        ContentSecurityPolicyController controller = new ContentSecurityPolicyController(listener,
            new ContentSecurityPolicyReportBodyReader(server.getApplicationContext().getBean(JsonMapper.class)));

        Logger logger = (Logger) LoggerFactory.getLogger(ContentSecurityPolicyController.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        HttpResponse<?> response;
        try {
            response = controller.report(HttpRequest.POST(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH, null));
            controller.report(HttpRequest.POST(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH, null));
        } finally {
            logger.detachAppender(appender);
        }

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertEquals(List.of(), listener.batches);
        assertEquals(1, appender.list.size(), "a delivery whose body the runtime hid is logged once, not silently rejected");
        assertEquals(Level.WARN, appender.list.get(0).getLevel());
    }

    private ContentSecurityPolicyController controller() {
        return new ContentSecurityPolicyController(listener,
            new ContentSecurityPolicyReportBodyReader(server.getApplicationContext().getBean(JsonMapper.class)));
    }

    /**
     * A server request, as a servlet runtime passes it to the route, that counts how often its body is opened.
     */
    private static final class ServerRequest extends HttpRequestWrapper<Object> implements ServerHttpRequest<Object> {
        private final byte[] body;
        private int opened;

        ServerRequest(byte[] body) {
            super(HttpRequest.POST(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH, (Object) null)
                .contentType(ContentSecurityPolicyController.APPLICATION_REPORTS_JSON));
            this.body = body;
        }

        @Override
        public MutableHttpHeaders getHeaders() {
            return (MutableHttpHeaders) super.getHeaders();
        }

        @Override
        public ByteBody byteBody() {
            opened++;
            return byteBodyFactory().adapt(body);
        }
    }

    private Socket connect() throws IOException {
        Socket socket = new Socket(server.getHost(), server.getPort());
        socket.setSoTimeout(TIMEOUT_MILLIS);
        return socket;
    }

    private byte[] headers(String... headers) {
        StringBuilder request = new StringBuilder("POST " + ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH + " HTTP/1.1\r\n")
            .append("Host: ").append(server.getHost()).append(':').append(server.getPort()).append("\r\n")
            .append("Content-Type: ").append(ContentSecurityPolicyController.APPLICATION_REPORTS_JSON).append("\r\n");
        for (String header : headers) {
            request.append(header).append("\r\n");
        }
        return request.append("\r\n").toString().getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * Returns the status line of the final response, skipping an interim {@code 100 Continue}.
     */
    private static String finalStatusLine(Socket socket) throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
        String line = reader.readLine();
        while (line != null && line.startsWith("HTTP/1.1 100 ")) {
            // Skip the interim response and the empty line that ends it.
            reader.readLine();
            line = reader.readLine();
        }
        String status = line;
        assertTrue(status != null && status.startsWith("HTTP/1.1 "), () -> "expected a status line, got " + status);
        return status;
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
