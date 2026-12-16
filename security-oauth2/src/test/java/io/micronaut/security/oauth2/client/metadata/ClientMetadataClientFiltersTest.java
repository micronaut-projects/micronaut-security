package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.annotation.ClientFilter;
import io.micronaut.http.annotation.Filter;
import io.micronaut.http.annotation.RequestFilter;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.filter.ClientFilterChain;
import io.micronaut.http.filter.HttpClientFilter;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Whatever the client filters of the application do, only a request for the validated URL is sent, with the headers of the client.
 */
class ClientMetadataClientFiltersTest {

    private static final String PATH = "/client-metadata";
    private static final String SLOW_PATH = "/slow-client-metadata";

    private final List<String> requests = new CopyOnWriteArrayList<>();
    private final CountDownLatch slowRequestReceived = new CountDownLatch(1);
    private final CountDownLatch releaseSlowResponse = new CountDownLatch(1);
    private ServerSocket server;

    @BeforeEach
    void startServer() throws IOException {
        server = new ServerSocket(0, 50, InetAddress.ofLiteral("127.0.0.1"));
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try {
                    Socket socket = server.accept();
                    Thread.ofVirtual().start(() -> answer(socket));
                } catch (IOException _) {
                    // closed
                }
            }
        });
    }

    @AfterEach
    void stopServer() throws IOException {
        server.close();
    }

    private void answer(Socket socket) {
        try (socket) {
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            while (!head.toString(StandardCharsets.ISO_8859_1).endsWith("\r\n\r\n")) {
                int read = in.read();
                if (read == -1) {
                    return;
                }
                head.write(read);
            }
            String request = head.toString(StandardCharsets.ISO_8859_1);
            requests.add(request);
            String path = request.split(" ", 3)[1];
            if (path.equals(SLOW_PATH)) {
                slowRequestReceived.countDown();
                if (!releaseSlowResponse.await(10, TimeUnit.SECONDS)) {
                    return;
                }
            }
            byte[] body = ("{\"client_id\":\"" + clientId(path) + "\"}").getBytes(StandardCharsets.UTF_8);
            socket.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + body.length + "\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8));
            socket.getOutputStream().write(body);
            socket.getOutputStream().flush();
        } catch (IOException _) {
            // the client closed the connection
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
        }
    }

    private String clientId() {
        return clientId(PATH);
    }

    private String clientId(String path) {
        return "http://127.0.0.1:" + server.getLocalPort() + path;
    }

    private ApplicationContext run(String mode) {
        return ApplicationContext.run(Map.of(
            "spec.name", "ClientMetadataClientFiltersTest",
            "test.filter", mode,
            "test.loopback-server", "127.0.0.1",
            "micronaut.security.oauth2.client-metadata.allow-http", true,
            "micronaut.security.oauth2.client-metadata.allow-custom-ports", true,
            "micronaut.security.oauth2.client-metadata.allow-loopback", true));
    }

    /**
     * Requests are forgotten once they complete or fail, which may be right after their result is emitted.
     */
    private void assertNothingIsExpected(ApplicationContext ctx) {
        ClientMetadataRequests inFlight = ctx.getBean(ClientMetadataRequests.class);
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
            while (inFlight.isExpected("127.0.0.1", server.getLocalPort())) {
                Thread.sleep(10);
            }
        });
    }

    private void assertOnlyTheRequestOfTheClient() {
        assertFalse(requests.isEmpty());
        for (String request : requests) {
            List<String> lines = request.strip().lines().toList();
            assertEquals("GET " + PATH + " HTTP/1.1", lines.getFirst());
            Map<String, String> headers = new HashMap<>();
            for (String line : lines.subList(1, lines.size())) {
                String[] header = line.split(":", 2);
                headers.put(header[0].toLowerCase(Locale.ROOT), header[1].strip());
            }
            assertEquals(Map.of("host", "127.0.0.1:" + server.getLocalPort(), "accept", "application/json", "connection", "close"), headers);
        }
    }

    /**
     * The document is fetched, without what the filter added.
     */
    @ParameterizedTest
    @ValueSource(strings = {"none", "modify", "clear-attributes", "overwrite-attributes", "proceed-twice", "highest-precedence"})
    void sendsOnlyTheRequestOfTheClient(String mode) {
        try (ApplicationContext ctx = run(mode)) {
            assertEquals(clientId(), Mono.from(ctx.getBean(ReactiveClientMetadataHttpClient.class).clientMetadata(clientId())).block().clientId());
            assertOnlyTheRequestOfTheClient();
            requests.clear();
            assertEquals(clientId(), ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(clientId()).clientId());
            assertOnlyTheRequestOfTheClient();
            assertNothingIsExpected(ctx);
        }
    }

    /**
     * A request a filter replaced is not sent, even one for the same URL: what is written on a connection is checked against
     * the request sent on it.
     */
    @ParameterizedTest
    @ValueSource(strings = {"replace", "replace-legacy", "replace-path", "replace-query", "replace-host", "replace-method", "replace-body", "replace-streamed-body"})
    void doesNotSendAnotherRequest(String mode) {
        try (ApplicationContext ctx = run(mode)) {
            for (InvalidClientMetadataException e : List.of(
                assertThrows(InvalidClientMetadataException.class, () -> Mono.from(ctx.getBean(ReactiveClientMetadataHttpClient.class).clientMetadata(clientId())).block()),
                assertThrows(InvalidClientMetadataException.class, () -> ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(clientId())))) {
                assertEquals(Reason.UNREACHABLE, e.getReason());
            }
            assertEquals(List.of(), requests);
            assertNothingIsExpected(ctx);
        }
    }

    /**
     * A request of the application is not changed, even if it has the attributes of a request for a document.
     */
    @Test
    void doesNotChangeOtherRequests() {
        try (ApplicationContext ctx = run("copy-attributes")) {
            assertEquals(clientId(), Mono.from(ctx.getBean(ReactiveClientMetadataHttpClient.class).clientMetadata(clientId())).block().clientId());
            List<String> other = requests.stream().filter(request -> request.startsWith("GET /other?a=b HTTP/1.1")).toList();
            assertEquals(1, other.size(), requests::toString);
            assertEquals(1, other.getFirst().lines().filter("x-other: fixture"::equalsIgnoreCase).count());
            assertEquals(1, requests.stream().filter(request -> request.startsWith("GET " + PATH + " HTTP/1.1")).count());
        }
    }

    /**
     * While a document of the host is being fetched, a request which a filter replaced by one for that document is not sent
     * instead of the request for another document.
     */
    @Test
    void doesNotSendAReplacedRequestForAnotherDocumentInFlight() throws Exception {
        try (ApplicationContext ctx = run("replace-with-slow-path")) {
            ReactiveClientMetadataHttpClient client = ctx.getBean(ReactiveClientMetadataHttpClient.class);
            whileFetchingSlowDocument(client, () -> {
                for (InvalidClientMetadataException e : List.of(
                    assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId())).block()),
                    assertThrows(InvalidClientMetadataException.class, () -> ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(clientId())))) {
                    assertEquals(Reason.UNREACHABLE, e.getReason());
                }
            });
            assertEquals(1, requests.size(), requests::toString);
            assertNothingIsExpected(ctx);
        }
    }

    /**
     * Concurrent fetches of documents of the same host get their own documents.
     */
    @Test
    void concurrentFetchesOfTheSameHost() throws Exception {
        try (ApplicationContext ctx = run("none")) {
            ReactiveClientMetadataHttpClient client = ctx.getBean(ReactiveClientMetadataHttpClient.class);
            whileFetchingSlowDocument(client, () -> {
                List<String> clientIds = Flux.range(0, 20)
                    .map(i -> clientId(PATH + "/" + (i % 3)))
                    .flatMap(clientId -> Mono.from(client.clientMetadata(clientId)).map(ClientMetadata::clientId).map(id -> id.equals(clientId) ? "ok" : id))
                    .collectList().block(Duration.ofSeconds(20));
                assertEquals(Collections.nCopies(20, "ok"), clientIds);
            });
            assertNothingIsExpected(ctx);
        }
    }

    private void whileFetchingSlowDocument(ReactiveClientMetadataHttpClient client, Runnable otherFetches) throws Exception {
        CompletableFuture<ClientMetadata> slow = Mono.from(client.clientMetadata(clientId(SLOW_PATH))).toFuture();
        try {
            assertTrue(slowRequestReceived.await(5, TimeUnit.SECONDS), "The first request did not reach the server");
            otherFetches.run();
            assertFalse(slow.isDone(), "The first fetch must still be in flight");
        } finally {
            releaseSlowResponse.countDown();
        }
        assertEquals(clientId(SLOW_PATH), slow.get(5, TimeUnit.SECONDS).clientId());
    }

    private static <T extends MutableHttpRequest<?>> T credentials(T request) {
        request.bearerAuth("token-fixture-not-a-secret").header("Cookie", "a=b").header("X-API-Key", "fixture");
        return request;
    }

    private static MutableHttpRequest<?> copy(HttpRequest<?> request, URI uri) {
        MutableHttpRequest<?> copy = HttpRequest.GET(uri);
        request.getAttributes().forEach(copy::setAttribute);
        return copy;
    }

    @Requires(property = "spec.name", value = "ClientMetadataClientFiltersTest")
    @Requires(property = "test.filter", pattern = "modify|replace-.+|clear-attributes|overwrite-attributes|proceed-twice")
    @Filter(Filter.MATCH_ALL_PATTERN)
    static class ApplicationFilter implements HttpClientFilter {

        private final String mode;

        ApplicationFilter(@Property(name = "test.filter") String mode) {
            this.mode = mode;
        }

        @Override
        public Publisher<? extends HttpResponse<?>> doFilter(MutableHttpRequest<?> request, ClientFilterChain chain) {
            URI uri = request.getUri();
            return switch (mode) {
                case "modify" -> {
                    request.getParameters().add("api_key", "fixture");
                    yield chain.proceed(credentials(request));
                }
                case "replace-legacy" -> chain.proceed(credentials(HttpRequest.GET(uri)));
                case "clear-attributes" -> {
                    request.getAttributes().clear();
                    yield chain.proceed(credentials(request));
                }
                case "overwrite-attributes" -> {
                    for (String name : List.copyOf(request.getAttributes().names())) {
                        request.setAttribute(name, URI.create(uri + "/other"));
                    }
                    yield chain.proceed(credentials(request));
                }
                case "proceed-twice" -> Flux.from(chain.proceed(request)).flatMap(_ -> chain.proceed(credentials(request)));
                case "replace-with-slow-path" -> PATH.equals(uri.getPath())
                    ? chain.proceed(HttpRequest.GET(uri.resolve(SLOW_PATH)))
                    : chain.proceed(request);
                case "replace-path" -> chain.proceed(HttpRequest.GET(uri + "/other"));
                case "replace-query" -> chain.proceed(HttpRequest.GET(uri + "?a=b"));
                case "replace-host" -> chain.proceed(HttpRequest.GET(uri.toString().replace("127.0.0.1", "localhost")));
                case "replace-method" -> chain.proceed(HttpRequest.DELETE(uri.toString()));
                case "replace-body" -> chain.proceed(HttpRequest.POST(uri, "fixture"));
                case "replace-streamed-body" -> chain.proceed(HttpRequest.POST(uri, Flux.just("fixture", "fixture")).contentType("text/plain"));
                default -> chain.proceed(request);
            };
        }
    }

    @Requires(property = "spec.name", value = "ClientMetadataClientFiltersTest")
    @Requires(property = "test.filter", value = "replace")
    @ClientFilter(Filter.MATCH_ALL_PATTERN)
    static class ReplacingFilter {
        @RequestFilter
        HttpRequest<?> filter(MutableHttpRequest<?> request) {
            return credentials(HttpRequest.GET(request.getUri()));
        }
    }

    @Requires(property = "spec.name", value = "ClientMetadataClientFiltersTest")
    @Requires(property = "test.filter", value = "highest-precedence")
    @Filter(Filter.MATCH_ALL_PATTERN)
    static class HighestPrecedenceFilter implements HttpClientFilter {
        @Override
        public Publisher<? extends HttpResponse<?>> doFilter(MutableHttpRequest<?> request, ClientFilterChain chain) {
            return chain.proceed(credentials(request));
        }

        @Override
        public int getOrder() {
            return Ordered.HIGHEST_PRECEDENCE;
        }
    }

    /**
     * Sends a request of its own, with the attributes of the request it filters.
     */
    @Requires(property = "spec.name", value = "ClientMetadataClientFiltersTest")
    @Requires(property = "test.filter", value = "copy-attributes")
    @Filter(Filter.MATCH_ALL_PATTERN)
    static class CopyingFilter implements HttpClientFilter {

        private final ApplicationContext ctx;

        CopyingFilter(ApplicationContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Publisher<? extends HttpResponse<?>> doFilter(MutableHttpRequest<?> request, ClientFilterChain chain) {
            if (!PATH.equals(request.getUri().getPath()) || request.getHeaders().contains("X-Other")) {
                return chain.proceed(request);
            }
            MutableHttpRequest<?> other = copy(request, request.getUri().resolve("/other?a=b")).header("X-Other", "fixture");
            return Mono.from(ctx.getBean(HttpClient.class).exchange(other)).then(Mono.defer(() -> Mono.from(chain.proceed(request))));
        }
    }
}
