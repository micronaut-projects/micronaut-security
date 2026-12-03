package io.micronaut.security.test.tomcat;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Filter;
import io.micronaut.http.filter.HttpServerFilter;
import io.micronaut.http.filter.ServerFilterChain;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.security.csp.report.ContentSecurityPolicyReport;
import io.micronaut.security.csp.report.ContentSecurityPolicyReportHandler;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;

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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The report controller reads the request body as a stream; this test proves that it also works on
 * the servlet runtime.
 */
@Property(name = "micronaut.security.token.jwt.signatures.secret.generator.secret", value = "pleaseChangeThisSecretForANewOne")
@Property(name = "micronaut.security.csp.report-to.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.intercept-url-map[0].pattern", value = "/csp/report")
@Property(name = "micronaut.security.intercept-url-map[0].http-method", value = "POST")
@Property(name = "micronaut.security.intercept-url-map[0].access[0]", value = "isAnonymous()")
@Property(name = "spec.name", value = "ContentSecurityPolicyReportTest")
@Property(name = "micronaut.server.max-request-size", value = "16MB")
@MicronautTest
class ContentSecurityPolicyReportTest {
    /** The body limit of the report controller. */
    private static final int MAX_BODY_BYTES = 1024 * 1024;
    private static final int TIMEOUT_MILLIS = 10_000;
    private static final String MUTATE_HEADER = "X-Mutate";
    private static final String MUTATED_HEADER = "X-Mutated";
    private static final String REPORT = """
        [{"type": "csp-hash", "age": 1, "url": "https://example.com/", "user_agent": "Example Browser",
          "body": {"document_url": "https://example.com/", "hash": "sha256-example"}}]
        """;

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Inject
    Reports reports;

    @Inject
    EmbeddedServer server;

    @Test
    void tomcatDeliversAReportBatchToTheHandler() {
        reports.received.clear();

        assertEquals(HttpStatus.NO_CONTENT, httpClient.toBlocking().exchange(request(REPORT)).getStatus());
        assertEquals(1, reports.received.size());
        assertEquals("sha256-example", reports.received.get(0).body() instanceof io.micronaut.security.csp.report.ContentSecurityPolicyHashReportBody hash
            ? hash.hash() : null);
    }

    @Test
    void tomcatDeliversTheBatchOfARequestThatAFilterMutated() {
        reports.received.clear();

        assertEquals(HttpStatus.NO_CONTENT, httpClient.toBlocking().exchange(request(REPORT).header(MUTATE_HEADER, "true")).getStatus());
        assertEquals(1, reports.received.size());
        assertEquals("true", reports.mutatedHeader, "the controller received the mutated request");
    }

    @Test
    void tomcatRejectsAnInvalidBatch() {
        HttpClientResponseException exception = assertThrows(HttpClientResponseException.class,
            () -> httpClient.toBlocking().exchange(request("[{")));

        assertEquals(HttpStatus.BAD_REQUEST, exception.getStatus());
    }

    @Test
    void tomcatRejectsAChunkedBodyOverTheLimitBeforeTheClientFinishesSendingIt() throws IOException {
        reports.received.clear();
        try (Socket socket = connect()) {
            OutputStream out = socket.getOutputStream();
            out.write(headers("Transfer-Encoding: chunked"));
            byte[] chunk = new byte[MAX_BODY_BYTES + 1024];
            Arrays.fill(chunk, (byte) ' ');
            chunk[0] = '[';
            out.write((Integer.toHexString(chunk.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
            out.write(chunk);
            out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            // The terminating chunk is never sent: a runtime that buffered the whole body before the
            // controller ran would wait for it until the read times out.

            assertEquals("HTTP/1.1 400", finalStatusLine(socket));
        }
        assertEquals(List.of(), reports.received);
    }

    @Test
    void tomcatRejectsADeclaredLengthOverTheLimitWithoutReadingTheBody() throws IOException {
        reports.received.clear();
        try (Socket socket = connect()) {
            OutputStream out = socket.getOutputStream();
            out.write(headers("Content-Length: " + (MAX_BODY_BYTES + 1)));
            out.flush();
            // The body is never sent: a runtime that buffered it before the controller ran would wait
            // for it until the read times out.

            assertEquals("HTTP/1.1 400", finalStatusLine(socket));
        }
        assertEquals(List.of(), reports.received);
    }

    @Test
    void tomcatAcceptsAChunkedBatchWithinTheLimit() throws IOException {
        reports.received.clear();
        try (Socket socket = connect()) {
            OutputStream out = socket.getOutputStream();
            byte[] batch = REPORT.getBytes(StandardCharsets.UTF_8);
            out.write(headers("Transfer-Encoding: chunked"));
            out.write((Integer.toHexString(batch.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
            out.write(batch);
            out.write("\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();

            assertEquals("HTTP/1.1 204", finalStatusLine(socket));
        }
        assertEquals(1, reports.received.size());
    }

    private Socket connect() throws IOException {
        Socket socket = new Socket(server.getHost(), server.getPort());
        socket.setSoTimeout(TIMEOUT_MILLIS);
        return socket;
    }

    private byte[] headers(String... headers) {
        StringBuilder request = new StringBuilder("POST /csp/report HTTP/1.1\r\n")
            .append("Host: ").append(server.getHost()).append(':').append(server.getPort()).append("\r\n")
            .append("Content-Type: application/reports+json\r\n");
        for (String header : headers) {
            request.append(header).append("\r\n");
        }
        return request.append("\r\n").toString().getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * Returns the status line of the final response without its reason phrase, skipping an interim
     * {@code 100 Continue}.
     */
    private static String finalStatusLine(Socket socket) throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
        String line = reader.readLine();
        while (line != null && line.startsWith("HTTP/1.1 100")) {
            reader.readLine();
            line = reader.readLine();
        }
        String status = line;
        assertTrue(status != null && status.startsWith("HTTP/1.1 "), () -> "expected a status line, got " + status);
        return status.substring(0, "HTTP/1.1 000".length());
    }

    private static MutableHttpRequest<byte[]> request(String json) {
        return HttpRequest.POST("/csp/report", json.getBytes(StandardCharsets.UTF_8))
            .contentType(MediaType.of("application/reports+json"));
    }

    @Requires(property = "spec.name", value = "ContentSecurityPolicyReportTest")
    @Singleton
    static class Reports implements ContentSecurityPolicyReportHandler {
        private final List<ContentSecurityPolicyReport> received = new CopyOnWriteArrayList<>();
        private volatile String mutatedHeader;

        @Override
        public void handle(List<ContentSecurityPolicyReport> reports, HttpRequest<?> request) {
            received.addAll(reports);
            mutatedHeader = request.getHeaders().get(MUTATED_HEADER);
        }
    }

    /**
     * Continues with a mutable view of the request when the client asks for it.
     */
    @Requires(property = "spec.name", value = "ContentSecurityPolicyReportTest")
    @Filter("/csp/report")
    static class HeaderMutatingFilter implements HttpServerFilter {
        @Override
        public Publisher<MutableHttpResponse<?>> doFilter(HttpRequest<?> request, ServerFilterChain chain) {
            if (request.getHeaders().contains(MUTATE_HEADER)) {
                return chain.proceed(request.mutate().header(MUTATED_HEADER, "true"));
            }
            return chain.proceed(request);
        }

        @Override
        public int getOrder() {
            return Ordered.HIGHEST_PRECEDENCE;
        }
    }
}
