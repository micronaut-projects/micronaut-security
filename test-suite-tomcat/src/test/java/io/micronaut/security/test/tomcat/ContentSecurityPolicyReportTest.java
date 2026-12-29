package io.micronaut.security.test.tomcat;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Order;
import io.micronaut.core.type.Argument;
import io.micronaut.core.type.Headers;
import io.micronaut.core.util.StringUtils;
import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Filter;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.RequestFilter;
import io.micronaut.http.annotation.ServerFilter;
import io.micronaut.http.body.MessageBodyReader;
import io.micronaut.http.codec.CodecException;
import io.micronaut.http.filter.HttpServerFilter;
import io.micronaut.http.filter.ServerFilterChain;
import io.micronaut.http.server.annotation.PreMatching;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.csp.report.ContentSecurityPolicyHashReportBody;
import io.micronaut.security.csp.report.ContentSecurityPolicyReport;
import io.micronaut.security.csp.report.ContentSecurityPolicyReportHandler;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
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
 * the servlet runtime, also behind filters that continue with a mutable view of the request.
 */
@Property(name = "micronaut.security.token.jwt.signatures.secret.generator.secret", value = "pleaseChangeThisSecretForANewOne")
@Property(name = "micronaut.security.csp.report-to.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.intercept-url-map[0].pattern", value = "/csp/report")
@Property(name = "micronaut.security.intercept-url-map[0].http-method", value = "POST")
@Property(name = "micronaut.security.intercept-url-map[0].access[0]", value = "isAnonymous()")
@Property(name = "spec.name", value = "ContentSecurityPolicyReportTest")
@Property(name = "micronaut.server.max-request-size", value = "16MB")
// Some tests leave an upload unfinished to verify early rejection. Isolate their asynchronous
// servlet cleanup so Tomcat cannot recycle a closing input stream into the next test.
@MicronautTest(rebuildContext = true)
class ContentSecurityPolicyReportTest {
    /** The body limit of the report controller. */
    private static final int MAX_BODY_BYTES = 1024 * 1024;
    private static final int TIMEOUT_MILLIS = 10_000;
    private static final String MUTATE_HEADER = "X-Mutate";
    private static final String MUTATED_HEADER = "X-Mutated";
    private static final String REPLACE_HEADER = "X-Replace-Body";
    private static final String REPLACE_STREAM_HEADER = "X-Replace-Body-Stream";
    private static final String REPORT = batch("sha256-example");

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Inject
    Reports reports;

    @Inject
    EmbeddedServer server;

    @Test
    void aDifferentHandlerAtTheReportPathCanAcceptALargerUpload() {
        byte[] upload = new byte[MAX_BODY_BYTES + 1];
        String received = httpClient.toBlocking().retrieve(HttpRequest.POST("/csp/report", upload)
            .contentType(MediaType.APPLICATION_OCTET_STREAM_TYPE).accept(MediaType.TEXT_PLAIN_TYPE));

        assertEquals(Integer.toString(upload.length), received);
    }

    @Test
    void anotherReportingEndpointUsesItsOwnStreamReaderWithoutTheCspLimit() {
        byte[] batch = ("[" + " ".repeat(MAX_BODY_BYTES) + "]").getBytes(StandardCharsets.UTF_8);
        String received = httpClient.toBlocking().retrieve(HttpRequest.POST("/other-reports", batch)
            .contentType(MediaType.of("application/reports+json")).accept(MediaType.TEXT_PLAIN_TYPE));

        assertEquals(Integer.toString(batch.length), received);
    }

    @Test
    void tomcatDeliversAReportBatchToTheHandler() {
        reports.received.clear();

        assertEquals(HttpStatus.NO_CONTENT, httpClient.toBlocking().exchange(request(REPORT)).getStatus());
        assertEquals(1, reports.received.size());
        assertEquals(List.of("sha256-example"), reports.hashes());
    }

    @Test
    void tomcatDeliversTheBatchBehindAHeaderOnlyMutationByACatchAllPreMatchingFilter() {
        reports.received.clear();

        assertEquals(HttpStatus.NO_CONTENT, httpClient.toBlocking().exchange(request(REPORT).header(MUTATE_HEADER, "true")).getStatus());
        assertEquals(List.of("sha256-example"), reports.hashes());
        assertEquals("true", reports.mutatedHeader, "the controller received the mutated request");
    }

    @Test
    void tomcatDeliversTheBatchThatAFilterSetAsTheBodyStreamOfTheRequest() {
        reports.received.clear();

        assertEquals(HttpStatus.NO_CONTENT, httpClient.toBlocking().exchange(request(REPORT).header(REPLACE_STREAM_HEADER, "sha256-b")).getStatus());
        assertEquals(List.of("sha256-b"), reports.hashes());
    }

    @Test
    void tomcatDecodesTheDeliveredBatchWhenAFilterSetABodyThatIsNotAStream() {
        reports.received.clear();

        assertEquals(HttpStatus.NO_CONTENT, httpClient.toBlocking().exchange(request(REPORT).header(REPLACE_HEADER, "sha256-b")).getStatus());
        // micronaut-servlet binds a body argument from the body stream of the request, which a body
        // of another type set by a filter does not replace; the documentation states this.
        assertEquals(List.of("sha256-example"), reports.hashes());
    }

    @Test
    void tomcatRejectsAChunkedBodyOverTheLimitBehindAHeaderOnlyMutation() throws IOException {
        reports.received.clear();
        try (Socket socket = connect()) {
            sendUnterminatedChunkOverTheLimit(socket, MUTATE_HEADER + ": true");

            assertEquals("HTTP/1.1 400", finalStatusLine(socket));
        }
        assertEquals(List.of(), reports.received);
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
            sendUnterminatedChunkOverTheLimit(socket);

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

    /**
     * Sends the headers of a chunked request and one chunk larger than the body limit, but not the
     * terminating chunk: a runtime that buffered the whole body before the controller ran would
     * wait for it until the read times out.
     */
    private void sendUnterminatedChunkOverTheLimit(Socket socket, String... headers) throws IOException {
        String[] chunked = Arrays.copyOf(headers, headers.length + 1);
        chunked[headers.length] = "Transfer-Encoding: chunked";
        OutputStream out = socket.getOutputStream();
        out.write(headers(chunked));
        byte[] chunk = new byte[MAX_BODY_BYTES + 1024];
        Arrays.fill(chunk, (byte) ' ');
        // Complete the JSON array early so ignoring the rest would deliver a report.
        byte[] report = REPORT.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(report, 0, chunk, 0, report.length);
        out.write((Integer.toHexString(chunk.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
        out.write(chunk);
        out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
        out.flush();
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

    private static String batch(String hash) {
        return """
            [{"type": "csp-hash", "age": 1, "url": "https://example.com/", "user_agent": "Example Browser",
              "body": {"document_url": "https://example.com/", "hash": "%s"}}]
            """.formatted(hash);
    }

    private static MutableHttpRequest<byte[]> request(String json) {
        return HttpRequest.POST("/csp/report", json.getBytes(StandardCharsets.UTF_8))
            .contentType(MediaType.of("application/reports+json"));
    }

    @Requires(property = "spec.name", value = "ContentSecurityPolicyReportTest")
    @Controller
    @Secured(SecurityRule.IS_ANONYMOUS)
    static class OtherReportController {
        @Post(value = "/csp/report", consumes = MediaType.APPLICATION_OCTET_STREAM, produces = MediaType.TEXT_PLAIN)
        String upload(@Body byte[] bytes) {
            return Integer.toString(bytes.length);
        }

        @Post(value = "/other-reports", consumes = "application/reports+json", produces = MediaType.TEXT_PLAIN)
        String collect(@Body InputStream stream) throws IOException {
            return Integer.toString(stream.readAllBytes().length);
        }
    }

    @Requires(property = "spec.name", value = "ContentSecurityPolicyReportTest")
    @Singleton
    @Consumes("application/reports+json")
    @Order(Ordered.LOWEST_PRECEDENCE)
    static class ApplicationStreamReader implements MessageBodyReader<InputStream> {
        @Override
        public InputStream read(Argument<InputStream> type, @Nullable MediaType mediaType, Headers headers, InputStream input) {
            try {
                return new ByteArrayInputStream(input.readAllBytes());
            } catch (IOException e) {
                throw new CodecException("Cannot read the application report", e);
            }
        }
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

        List<String> hashes() {
            return received.stream()
                .map(report -> ((ContentSecurityPolicyHashReportBody) report.body()).hash())
                .toList();
        }
    }

    /**
     * Matches every request, runs before route matching and is ordered first; it continues with a
     * mutable view of the request when the client asks for it.
     */
    @Requires(property = "spec.name", value = "ContentSecurityPolicyReportTest")
    @ServerFilter(ServerFilter.MATCH_ALL_PATTERN)
    static class CatchAllPreMatchingHeaderFilter implements Ordered {
        @PreMatching
        @RequestFilter
        HttpRequest<?> addHeader(HttpRequest<?> request) {
            return request.getHeaders().contains(MUTATE_HEADER) ? request.mutate().header(MUTATED_HEADER, "true") : request;
        }

        @Override
        public int getOrder() {
            return Ordered.HIGHEST_PRECEDENCE;
        }
    }

    /**
     * Replaces the body of the request with a batch that has the hash the client names.
     */
    @Requires(property = "spec.name", value = "ContentSecurityPolicyReportTest")
    @Filter("/csp/report")
    static class BodyReplacingFilter implements HttpServerFilter {
        @Override
        public Publisher<MutableHttpResponse<?>> doFilter(HttpRequest<?> request, ServerFilterChain chain) {
            String hash = request.getHeaders().get(REPLACE_HEADER);
            if (hash != null) {
                return chain.proceed(request.mutate().body(batch(hash).getBytes(StandardCharsets.UTF_8)));
            }
            String streamHash = request.getHeaders().get(REPLACE_STREAM_HEADER);
            if (streamHash != null) {
                return chain.proceed(request.mutate().body(new ByteArrayInputStream(batch(streamHash).getBytes(StandardCharsets.UTF_8))));
            }
            return chain.proceed(request);
        }
    }
}
