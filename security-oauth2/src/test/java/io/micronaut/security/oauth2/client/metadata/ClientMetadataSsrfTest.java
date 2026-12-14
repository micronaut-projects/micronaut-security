package io.micronaut.security.oauth2.client.metadata;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.BeanCreatedEvent;
import io.micronaut.context.event.BeanCreatedEventListener;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.annotation.ClientFilter;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Filter;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.RequestFilter;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.netty.NettyClientCustomizer;
import io.micronaut.http.server.netty.configuration.NettyHttpServerConfiguration;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.http.filter.ClientFilterChain;
import io.micronaut.http.ssl.ClientSslConfiguration;
import io.micronaut.http.ssl.SslConfiguration;
import io.micronaut.http.filter.HttpClientFilter;
import io.micronaut.http.uri.UriBuilder;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.rules.SecurityRule;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import org.reactivestreams.Publisher;
import org.slf4j.LoggerFactory;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.ExtendedSSLSession;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import reactor.core.publisher.Flux;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Server-side request forgery tests of the default clients, against sockets which count the connections they accept.
 */
@Timeout(60)
class ClientMetadataSsrfTest {

    private static final String PREFIX = "micronaut.security.oauth2.client-metadata.";
    private static final String PASSWORD = "changeit-fixture-not-a-secret";

    /**
     * A genuinely public address, which {@link ConnectionInterceptor} never lets a connection be made to.
     */
    private static final String PUBLIC = "8.8.8.8";

    private final AtomicInteger connections = new AtomicInteger();
    private ServerSocket target;
    private volatile String head = "";

    @BeforeEach
    void startTarget() throws IOException {
        target = listen(InetAddress.ofLiteral("127.0.0.1"));
    }

    @AfterEach
    void stopTarget() throws IOException {
        target.close();
    }

    private ServerSocket listen(InetAddress address) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, address);
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    connections.incrementAndGet();
                    head = readHead(socket.getInputStream());
                    String host = host(head);
                    byte[] body = ("{\"client_id\":\"http://" + host + "/client-metadata\"}").getBytes(StandardCharsets.UTF_8);
                    socket.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
                        + body.length + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                    socket.getOutputStream().write(body);
                } catch (IOException _) {
                    // closed
                }
            }
        });
        return server;
    }

    private static String readHead(InputStream in) throws IOException {
        StringBuilder head = new StringBuilder();
        int c;
        while (!head.toString().endsWith("\r\n\r\n") && (c = in.read()) != -1) {
            head.append((char) c);
        }
        return head.toString();
    }

    private static String host(String head) {
        return head.lines().filter(line -> line.toLowerCase().startsWith("host:")).map(line -> line.substring(5).strip()).findFirst().orElse("");
    }

    private ApplicationContext run(boolean http, boolean ports, boolean loopback, Map<String, Object> other) {
        Map<String, Object> config = new HashMap<>(other);
        config.put("spec.name", "ClientMetadataSsrfTest");
        config.put(PREFIX + "allow-http", http);
        config.put(PREFIX + "allow-custom-ports", ports);
        config.put(PREFIX + "allow-loopback", loopback);
        config.putIfAbsent("micronaut.http.client.connect-timeout", "500ms");
        // stands in for a server whose listeners are bound to this loopback address, which cannot be established
        config.putIfAbsent("test.loopback-server", "127.0.0.1");
        return ApplicationContext.run(config);
    }

    private ApplicationContext run(boolean loopback) {
        return run(true, true, loopback, Map.of());
    }

    private static InvalidClientMetadataException assertRejected(ApplicationContext ctx, String clientId) {
        return assertThrows(InvalidClientMetadataException.class, () -> ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(clientId));
    }

    private static void assertUnreachable(ApplicationContext ctx, String clientId) {
        InvalidClientMetadataException e = assertRejected(ctx, clientId);
        assertEquals(Reason.UNREACHABLE, e.getReason());
        assertEquals("The client metadata document cannot be fetched", e.getMessage());
    }

    private String url(String host) {
        return "http://" + host + ":" + target.getLocalPort() + "/client-metadata";
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "2130706433", "localhost", "localhost.", "LOCALHOST", "0.0.0.0", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "127.0.0.2", "[::]"})
    void doesNotConnectToLoopbackWhateverTheNotation(String host) {
        try (ApplicationContext ctx = run(false)) {
            assertUnreachable(ctx, url(host));
            assertEquals(0, connections.get());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.1", "0x7f.0.0.1", "127.0.0.1.", "0x7f000001", "017700000001"})
    void doesNotConnectToLoopbackWithNotationsWhichAreNotHosts(String host) {
        try (ApplicationContext ctx = run(false)) {
            assertRejected(ctx, url(host));
            assertEquals(0, connections.get());
        }
    }

    @Test
    void doesNotConnectToIpv6Loopback() throws IOException {
        try (ServerSocket ipv6 = listen(InetAddress.ofLiteral("::1")); ApplicationContext ctx = run(false)) {
            assertUnreachable(ctx, "http://[::1]:" + ipv6.getLocalPort() + "/client-metadata");
            assertEquals(0, connections.get());
        }
    }

    /**
     * Positive control: the same request connects when loopback is allowed.
     */
    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "client.test"})
    void connectsWithTheOptOut(String host) {
        try (ApplicationContext ctx = run(true)) {
            ctx.getBean(FakeHostLookup.class).answer("client.test", "127.0.0.1");
            assertEquals(url(host), ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(url(host)).clientId());
            assertEquals(1, connections.get());
        }
    }

    @Test
    void doesNotConnectIfOneOfTheAddressesIsForbidden() {
        try (ApplicationContext ctx = run(false)) {
            FakeHostLookup lookup = ctx.getBean(FakeHostLookup.class);
            lookup.answer("client.test", "127.0.0.1", PUBLIC);
            lookup.answer("client.test", PUBLIC, "127.0.0.1");
            assertUnreachable(ctx, url("client.test"));
            assertUnreachable(ctx, url("client.test"));
            assertEquals(List.of(), ConnectionInterceptor.of(ctx));
            assertEquals(0, connections.get());
        }
    }

    /**
     * The name server answers a public address, then loopback. The only lookup of a request is the vetted one.
     */
    @Test
    void dnsRebindingDoesNotReachLoopback() {
        try (ApplicationContext ctx = run(false)) {
            FakeHostLookup lookup = ctx.getBean(FakeHostLookup.class);
            lookup.answer("client.test", PUBLIC);
            lookup.answer("client.test", "127.0.0.1");
            assertUnreachable(ctx, url("client.test"));
            assertEquals(List.of("client.test"), lookup.lookups);
            assertEquals(List.of(new InetSocketAddress(InetAddress.ofLiteral(PUBLIC), target.getLocalPort())), ConnectionInterceptor.of(ctx));
            assertEquals(0, connections.get());

            assertUnreachable(ctx, url("client.test"));
            assertEquals(List.of("client.test", "client.test"), lookup.lookups);
            assertEquals(1, ConnectionInterceptor.of(ctx).size(), "No connection is attempted to the second answer");
            assertEquals(0, connections.get());
        }
    }

    /**
     * The connection is made to the address of the vetted lookup: were there a second one, it would go elsewhere.
     */
    @Test
    void connectsToTheVettedAddress() {
        try (ApplicationContext ctx = run(true)) {
            FakeHostLookup lookup = ctx.getBean(FakeHostLookup.class);
            lookup.answer("client.test", "127.0.0.1");
            lookup.answer("client.test", PUBLIC);
            ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(url("client.test"));
            assertEquals(List.of("client.test"), lookup.lookups);
            assertEquals(List.of(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), target.getLocalPort())), ConnectionInterceptor.of(ctx));
            assertEquals(1, connections.get());
        }
    }

    /**
     * Section 10.7 of the draft allows loopback addresses in development only when the server runs on the same address.
     */
    @Test
    void theLoopbackOptOutRequiresTheAddressOfTheServer() {
        for (String serverAddress : List.of("127.0.0.2", "::1")) {
            try (ApplicationContext ctx = run(true, true, true, Map.of("test.loopback-server", serverAddress))) {
                assertUnreachable(ctx, url("127.0.0.1"));
                assertEquals(List.of(), ConnectionInterceptor.of(ctx), serverAddress);
                assertEquals(0, connections.get());
            }
        }
    }

    /**
     * With the Netty HTTP server, the exception follows the addresses its listeners are actually bound to: loopback
     * hosts on the address of the running server are fetched, and nothing is with a listener set in code to the wildcard
     * address, which takes precedence over micronaut.server.host.
     */
    @Test
    void theLoopbackOptOutFollowsTheRunningServer() {
        try (EmbeddedServer embeddedServer = ApplicationContext.run(EmbeddedServer.class, runningServer(Map.of("micronaut.server.host", "127.0.0.1")))) {
            ApplicationContext ctx = embeddedServer.getApplicationContext();
            assertEquals(url("127.0.0.1"), ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(url("127.0.0.1")).clientId());
            assertEquals(1, connections.get());
            assertUnreachable(ctx, "http://[::1]:" + target.getLocalPort() + "/client-metadata");
            assertEquals(1, connections.get());
        }
        try (EmbeddedServer embeddedServer = ApplicationContext.run(EmbeddedServer.class,
            runningServer(Map.of("micronaut.server.host", "127.0.0.1", "test.listener-in-code", "0.0.0.0")))) {
            ApplicationContext ctx = embeddedServer.getApplicationContext();
            assertUnreachable(ctx, url("127.0.0.1"));
            assertEquals(List.of(), ConnectionInterceptor.of(ctx));
            assertEquals(1, connections.get());
        }
    }

    private static Map<String, Object> runningServer(Map<String, Object> server) {
        Map<String, Object> config = new HashMap<>(server);
        config.put("spec.name", "ClientMetadataSsrfTest");
        config.put(PREFIX + "allow-http", true);
        config.put(PREFIX + "allow-custom-ports", true);
        config.put(PREFIX + "allow-loopback", true);
        return config;
    }

    @Requires(property = "test.listener-in-code")
    @Requires(property = "spec.name", value = "ClientMetadataSsrfTest")
    @Singleton
    static class ListenerInCode implements BeanCreatedEventListener<NettyHttpServerConfiguration> {
        private final String host;

        ListenerInCode(@Property(name = "test.listener-in-code") String host) {
            this.host = host;
        }

        @Override
        public NettyHttpServerConfiguration onCreated(BeanCreatedEvent<NettyHttpServerConfiguration> event) {
            event.getBean().setListeners(List.of(NettyHttpServerConfiguration.NettyListenerConfiguration.createTcp(host, -1, false, null, null)));
            return event.getBean();
        }
    }

    /**
     * With allow-loopback, a connection is allowed only while the server listens on its loopback address, which is checked
     * when a connection is opened. A connection kept alive by the host is not reused: each fetch opens one, and is
     * checked again.
     */
    @Test
    void doesNotReuseConnectionsWithTheLoopbackOptOut() throws IOException {
        AtomicInteger accepted = new AtomicInteger();
        try (ServerSocket keepAlive = keepAliveServer(accepted); ApplicationContext ctx = run(true)) {
            String clientId = "http://127.0.0.1:" + keepAlive.getLocalPort() + "/client-metadata";
            ClientMetadataHttpClient client = ctx.getBean(ClientMetadataHttpClient.class);
            assertEquals(clientId, client.clientMetadata(clientId).clientId());
            assertEquals(clientId, client.clientMetadata(clientId).clientId());
            assertEquals(2, accepted.get(), "every fetch opens a connection");

            // control: the host keeps connections alive, which the default client reuses
            accepted.set(0);
            HttpClient defaultClient = ctx.getBean(HttpClient.class);
            defaultClient.toBlocking().retrieve(clientId);
            defaultClient.toBlocking().retrieve(clientId);
            assertEquals(1, accepted.get());
        }
    }

    /**
     * The limit of connections per host of the default client configuration still applies with allow-loopback.
     */
    @Test
    void keepsTheLimitOfConnectionsPerHostWithTheLoopbackOptOut() throws Exception {
        AtomicInteger open = new AtomicInteger();
        AtomicInteger maxOpen = new AtomicInteger();
        try (ServerSocket slow = new ServerSocket(0, 50, InetAddress.ofLiteral("127.0.0.1"));
             ApplicationContext ctx = run(true, true, true, Map.of("micronaut.http.client.pool.max-concurrent-http1-connections", 1))) {
            Thread.ofVirtual().start(() -> {
                while (!slow.isClosed()) {
                    try {
                        Socket socket = slow.accept();
                        maxOpen.accumulateAndGet(open.incrementAndGet(), Math::max);
                        Thread.ofVirtual().start(() -> {
                            try (socket) {
                                String head = readHead(socket.getInputStream());
                                Thread.sleep(200);
                                byte[] body = ("{\"client_id\":\"http://" + host(head) + "/client-metadata\"}").getBytes(StandardCharsets.UTF_8);
                                socket.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                    + body.length + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                                socket.getOutputStream().write(body);
                                socket.getOutputStream().flush();
                                // the client closes the connection, which is not reused
                                while (socket.getInputStream().read() != -1) {
                                    // wait
                                }
                            } catch (IOException | InterruptedException _) {
                                // closed
                            } finally {
                                open.decrementAndGet();
                            }
                        });
                    } catch (IOException _) {
                        // closed
                    }
                }
            });
            String clientId = "http://127.0.0.1:" + slow.getLocalPort() + "/client-metadata";
            ReactiveClientMetadataHttpClient client = ctx.getBean(ReactiveClientMetadataHttpClient.class);
            List<ClientMetadata> fetched = Flux.range(0, 3)
                .flatMap(i -> client.clientMetadata(clientId))
                .collectList().block(Duration.ofSeconds(20));
            assertEquals(3, fetched.size());
            assertEquals(1, maxOpen.get(), "connections open at the same time");
        }
    }

    /**
     * An HTTP/1.1 server which keeps connections alive, and answers every request with a document for its URL.
     */
    private static ServerSocket keepAliveServer(AtomicInteger accepted) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.ofLiteral("127.0.0.1"));
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try {
                    Socket socket = server.accept();
                    accepted.incrementAndGet();
                    Thread.ofVirtual().start(() -> {
                        try (socket) {
                            while (true) {
                                String head = readHead(socket.getInputStream());
                                if (!head.endsWith("\r\n\r\n")) {
                                    return;
                                }
                                byte[] body = ("{\"client_id\":\"http://" + host(head) + "/client-metadata\"}").getBytes(StandardCharsets.UTF_8);
                                socket.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: "
                                    + body.length + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                                socket.getOutputStream().write(body);
                                socket.getOutputStream().flush();
                            }
                        } catch (IOException _) {
                            // closed
                        }
                    });
                } catch (IOException _) {
                    // closed
                }
            }
        });
        return server;
    }

    /**
     * A control for the tests above: a host with only public addresses is connected to.
     */
    @Test
    void attemptsToConnectToPublicAddresses() {
        try (ApplicationContext ctx = run(false)) {
            ctx.getBean(FakeHostLookup.class).answer("client.test", PUBLIC);
            assertUnreachable(ctx, url("client.test"));
            assertEquals(List.of(new InetSocketAddress(InetAddress.ofLiteral(PUBLIC), target.getLocalPort())), ConnectionInterceptor.of(ctx));
        }
    }

    @Test
    void aForbiddenHostCannotBeToldFromOneWhichDoesNotExist() {
        try (ApplicationContext ctx = run(false)) {
            ctx.getBean(FakeHostLookup.class).answer("internal.test", "10.1.2.3");
            assertEquals(describe(assertRejected(ctx, url("missing.test"))).replace("missing.test", "host"),
                describe(assertRejected(ctx, url("internal.test"))).replace("internal.test", "host"));
            assertTrue(Stream.of(describe(assertRejected(ctx, url("internal.test")))).noneMatch(text -> text.contains("10.1.2.3")));
        }
    }

    private static String describe(Throwable e) {
        StringBuilder description = new StringBuilder();
        if (e instanceof InvalidClientMetadataException invalid) {
            description.append(invalid.getReason());
        }
        for (Throwable t = e; t != null; t = t.getCause()) {
            description.append('|').append(t);
        }
        return description.toString();
    }

    @Test
    void otherClientsAreNotGuarded() {
        try (ApplicationContext ctx = run(false)) {
            assertUnreachable(ctx, url("127.0.0.1"));
            assertEquals(0, connections.get());
            FakeHostLookup lookup = ctx.getBean(FakeHostLookup.class);
            lookup.lookups.clear();
            HttpClient client = ctx.getBean(HttpClient.class);
            assertTrue(client.toBlocking().retrieve(url("127.0.0.1")).contains("client_id"));
            assertEquals(1, connections.get());
            assertTrue(lookup.lookups.isEmpty());
            assertNull(ctx.getBean(HttpClientConfiguration.class).getAddressResolverGroupName());
        }
    }

    /**
     * The HTTP client keeps a connection pool per host until it is closed, so it is replaced.
     */
    @Test
    void replacesTheHttpClientAfterANumberOfHosts() {
        try (ApplicationContext ctx = run(false)) {
            CreatedClients created = ctx.getBean(CreatedClients.class);
            ctx.getBean(ClientMetadataHttpClient.class);
            int before = created.clients.size();
            int hosts = RecyclingHttpClient.MAX_HOSTS * 4;
            for (int i = 0; i < hosts; i++) {
                assertUnreachable(ctx, "http://10.0." + (i >> 8) + "." + (i & 0xFF) + "/client-metadata");
            }
            assertEquals(before + 3, created.clients.size());
            List<HttpClient> own = created.clients.subList(before - 1, created.clients.size());
            assertEquals(1, own.stream().filter(HttpClient::isRunning).count());
            assertTrue(own.getLast().isRunning());

            // a client which replaced another is guarded too, and still works for a host it knows
            assertUnreachable(ctx, url("127.0.0.1"));
            assertEquals(0, connections.get());
        }
    }

    /**
     * Client filters of the application do not send credentials to the host, not even those of this library.
     */
    @Test
    void doesNotSendWhatClientFiltersAdd() {
        try (ApplicationContext ctx = run(true, true, true, Map.of("test.credentials-filter", true))) {
            ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(url("127.0.0.1"));
            assertEquals(List.of("accept", "connection", "host"), headerNames());
            // the HTTP client derives the Host header from the validated URL
            assertEquals("127.0.0.1:" + target.getLocalPort(), host(head));
            assertTrue(head.startsWith("GET /client-metadata HTTP/1.1\r\n"), head);

            // control: the filter does apply to other requests, which keep their headers
            ctx.getBean(HttpClient.class).toBlocking().retrieve(url("127.0.0.1"));
            assertTrue(headerNames().containsAll(List.of("authorization", "cookie", "x-api-key", "x-legacy-token")), head);
            assertEquals("virtual-host.test", host(head));
            String requestLine = head.lines().findFirst().orElseThrow();
            assertTrue(requestLine.contains("api_key=fixture") && requestLine.contains("legacy_key=fixture"), head);
        }
    }

    private List<String> headerNames() {
        return head.lines().skip(1).filter(line -> line.contains(":")).map(line -> line.substring(0, line.indexOf(':')).toLowerCase()).sorted().toList();
    }

    @Test
    void theDefaultsRejectHttpAndCustomPortsBeforeAnyLookup() {
        try (ApplicationContext ctx = run(false, false, true, Map.of())) {
            assertEquals(Reason.INVALID_CLIENT_ID_URL, assertRejected(ctx, url("127.0.0.1")).getReason());
            assertEquals(Reason.INVALID_CLIENT_ID_URL, assertRejected(ctx, url("127.0.0.1").replace("http:", "https:")).getReason());
            assertEquals(Reason.INVALID_CLIENT_ID_URL, assertRejected(ctx, "http://127.0.0.1/client-metadata").getReason());
            assertTrue(ctx.getBean(FakeHostLookup.class).lookups.isEmpty());
            assertEquals(0, connections.get());
        }
    }

    @Test
    void theDeadlineCoversTheLookup() {
        try (ApplicationContext ctx = run(true, true, true, Map.of("micronaut.http.client.request-timeout", "400ms"))) {
            ctx.getBean(FakeHostLookup.class).slow = true;
            long start = System.nanoTime();
            assertUnreachable(ctx, url("client.test"));
            assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofSeconds(4)) < 0);
            assertEquals(0, connections.get());
        }
    }

    @Test
    void theDeadlineCoversABodySentSlowly() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(command -> Thread.ofVirtual().start(command));
        server.createContext("/", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream out = exchange.getResponseBody()) {
                for (int i = 0; i < 200; i++) {
                    out.write(' ');
                    out.flush();
                    Thread.sleep(50);
                }
            } catch (InterruptedException _) {
                Thread.currentThread().interrupt();
            }
        });
        server.start();
        try (ApplicationContext ctx = run(true, true, true, Map.of("micronaut.http.client.request-timeout", "600ms"))) {
            long start = System.nanoTime();
            assertUnreachable(ctx, "http://127.0.0.1:" + server.getAddress().getPort() + "/client-metadata");
            assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofSeconds(5)) < 0);
        } finally {
            server.stop(0);
        }
    }

    /**
     * The client stops reading an endless body: the server cannot send much more than the limit and the socket buffers.
     */
    @Test
    void stopsReadingPastTheLimit() throws Exception {
        AtomicLong sent = new AtomicLong();
        try (ServerSocket endless = new ServerSocket(0, 1, InetAddress.ofLiteral("127.0.0.1")); ApplicationContext ctx = run(true)) {
            Thread writer = Thread.ofVirtual().start(() -> {
                try (Socket socket = endless.accept()) {
                    readHead(socket.getInputStream());
                    OutputStream out = socket.getOutputStream();
                    out.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n".getBytes(StandardCharsets.UTF_8));
                    byte[] chunk = new byte[8192];
                    while (sent.get() < 1024L * 1024 * 1024) {
                        out.write(chunk);
                        sent.addAndGet(chunk.length);
                    }
                } catch (IOException _) {
                    // the client closed the connection
                }
            });
            assertEquals(Reason.TOO_LARGE, assertRejected(ctx, "http://127.0.0.1:" + endless.getLocalPort() + "/client-metadata").getReason());
            assertTrue(writer.join(Duration.ofSeconds(10)), "The connection must be closed");
            assertTrue(sent.get() < 16L * 1024 * 1024, "sent " + sent.get());
        }
    }

    @ParameterizedTest
    @CsvSource({"application/json,text/html", "text/html,application/json", "application/json,application/json"})
    void rejectsMoreThanOneContentType(String first, String second) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String clientId = "http://127.0.0.1:" + server.getAddress().getPort() + "/client-metadata";
        byte[] body = ("{\"client_id\":\"" + clientId + "\"}").getBytes(StandardCharsets.UTF_8);
        server.createContext("/", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", first);
            exchange.getResponseHeaders().add("Content-Type", second);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        try (ApplicationContext ctx = run(true)) {
            assertEquals(Reason.UNSUPPORTED_CONTENT_TYPE, assertRejected(ctx, clientId).getReason());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void warnsAboutInsecureSettings() {
        assertEquals(List.of(), warnings(false, false, false));
        String prefix = "Protections of the client metadata requests against server-side request forgery are switched off: ";
        assertEquals(List.of(prefix + "allow-http=true, allow-custom-ports=false, allow-loopback=false"), warnings(true, false, false));
        assertEquals(List.of(prefix + "allow-http=false, allow-custom-ports=true, allow-loopback=false"), warnings(false, true, false));
        assertEquals(List.of(prefix + "allow-http=false, allow-custom-ports=false, allow-loopback=true"), warnings(false, false, true));
    }

    /**
     * allow-root-path relaxes no protection against server-side request forgery: it is not warned about, alone or with the
     * settings which do.
     */
    @Test
    void doesNotWarnAboutTheRootPath() {
        Map<String, Object> rootPath = Map.of(PREFIX + "allow-root-path", true);
        String prefix = "Protections of the client metadata requests against server-side request forgery are switched off: ";
        assertEquals(List.of(), warnings(false, false, false, rootPath));
        assertEquals(List.of(prefix + "allow-http=true, allow-custom-ports=false, allow-loopback=false"), warnings(true, false, false, rootPath));
        assertEquals(List.of(prefix + "allow-http=false, allow-custom-ports=true, allow-loopback=false"), warnings(false, true, false, rootPath));
        assertEquals(List.of(prefix + "allow-http=false, allow-custom-ports=false, allow-loopback=true"), warnings(false, false, true, rootPath));
        assertEquals(List.of(prefix + "allow-http=true, allow-custom-ports=true, allow-loopback=true"), warnings(true, true, true, rootPath));
    }

    private List<String> warnings(boolean http, boolean ports, boolean loopback) {
        return warnings(http, ports, loopback, Map.of());
    }

    private List<String> warnings(boolean http, boolean ports, boolean loopback, Map<String, Object> other) {
        Logger logger = (Logger) LoggerFactory.getLogger(DefaultReactiveClientMetadataHttpClient.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        Map<String, Object> config = new HashMap<>(other);
        config.put("micronaut.http.client.ssl.insecure-trust-all-certificates", true);
        try (ApplicationContext ctx = run(http, ports, loopback, config)) {
            ctx.getBean(ReactiveClientMetadataHttpClient.class);
        } finally {
            logger.detachAppender(appender);
        }
        return appender.list.stream().filter(event -> event.getLevel() == Level.WARN).map(ILoggingEvent::getFormattedMessage).toList();
    }

    @Test
    void doesNotDecompress() throws IOException {
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(compressed)) {
            gzip.write(new byte[10 * 1024 * 1024]);
        }
        AtomicReference<String> acceptEncoding = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            acceptEncoding.set(exchange.getRequestHeaders().getFirst("Accept-Encoding"));
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.getResponseHeaders().add("Content-Encoding", "gzip");
            exchange.sendResponseHeaders(200, compressed.size());
            try (OutputStream out = exchange.getResponseBody()) {
                compressed.writeTo(out);
            }
        });
        server.start();
        try (ApplicationContext ctx = run(true)) {
            assertEquals(Reason.UNREADABLE_DOCUMENT, assertRejected(ctx, "http://127.0.0.1:" + server.getAddress().getPort() + "/client-metadata").getReason());
            assertNull(acceptEncoding.get());
        } finally {
            server.stop(0);
        }
    }

    private static Path keyStore(Path dir, String name, String host) throws IOException, InterruptedException {
        Path keyStore = dir.resolve(name + ".p12");
        assertEquals(0, new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
            "-genkeypair", "-alias", name, "-keyalg", "EC", "-dname", "CN=" + host, "-ext", "san=dns:" + host,
            "-storetype", "PKCS12", "-keystore", keyStore.toString(), "-storepass", PASSWORD).inheritIO().start().waitFor());
        return keyStore;
    }

    private static Path trustStore(Path dir, Path keyStore, String alias) throws GeneralSecurityException, IOException {
        KeyStore keys = KeyStore.getInstance(keyStore.toFile(), PASSWORD.toCharArray());
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry(alias, keys.getCertificate(alias));
        Path trustStore = dir.resolve("trust-" + alias + ".p12");
        try (OutputStream out = Files.newOutputStream(trustStore)) {
            trust.store(out, PASSWORD.toCharArray());
        }
        return trustStore;
    }

    /**
     * An HTTPS server for client.test, which asks for a client certificate and accepts any, and records the Host header,
     * the server name and the client certificate of each request.
     */
    private static HttpsServer httpsServer(Path serverKeyStore, List<String> seen) throws GeneralSecurityException, IOException {
        KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(KeyStore.getInstance(serverKeyStore.toFile(), PASSWORD.toCharArray()), PASSWORD.toCharArray());
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(keyManagers.getKeyManagers(), new TrustManager[] {new AnyClientCertificate()}, null);
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(sslContext) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters parameters = getSSLContext().getDefaultSSLParameters();
                parameters.setWantClientAuth(true);
                params.setSSLParameters(parameters);
            }
        });
        server.createContext("/", exchange -> {
            String host = exchange.getRequestHeaders().getFirst("Host");
            ExtendedSSLSession session = (ExtendedSSLSession) ((HttpsExchange) exchange).getSSLSession();
            List<SNIServerName> sni = session.getRequestedServerNames();
            String clientCertificate;
            try {
                clientCertificate = ((X509Certificate) session.getPeerCertificates()[0]).getSubjectX500Principal().getName();
            } catch (SSLPeerUnverifiedException _) {
                clientCertificate = "none";
            }
            seen.add(host + " " + (sni.isEmpty() ? "" : new String(sni.getFirst().getEncoded(), StandardCharsets.US_ASCII)) + " " + clientCertificate);
            byte[] body = ("{\"client_id\":\"https://" + host + "/client-metadata\"}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        return server;
    }

    /**
     * The connection goes to the vetted address, with the host of the client identifier in SNI and in the Host header, and
     * the certificate is verified for that host.
     */
    @Test
    void tlsUsesTheHostOfTheClientIdentifier(@TempDir Path dir) throws Exception {
        Path serverKeyStore = keyStore(dir, "server", "client.test");
        Path trustStore = trustStore(dir, serverKeyStore, "server");
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpsServer server = httpsServer(serverKeyStore, seen);
        int port = server.getAddress().getPort();
        try (ApplicationContext ctx = run(false, true, true, Map.of("test.trust-store", trustStore.toString()))) {
            FakeHostLookup lookup = ctx.getBean(FakeHostLookup.class);
            lookup.answer("client.test", "127.0.0.1");
            lookup.answer("other.test", "127.0.0.1");
            String clientId = "https://client.test:" + port + "/client-metadata";
            assertEquals(clientId, ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(clientId).clientId());
            assertEquals(List.of("client.test:" + port + " client.test none"), seen);

            // the certificate is not valid for this host
            assertUnreachable(ctx, "https://other.test:" + port + "/client-metadata");
            assertEquals(1, seen.size());
        } finally {
            server.stop(0);
        }
    }

    /**
     * The client fetches over HTTP/1.1, which its connections are checked for, whatever HTTP version the default HTTP
     * client is configured with, from a server which also offers HTTP/2.
     */
    @ParameterizedTest
    @ValueSource(strings = {"HTTP_2_0", "HTTP_1_1", ""})
    void fetchesOverHttp1WhateverTheHttpVersionOfTheDefaultClient(String httpVersion, @TempDir Path dir) throws Exception {
        Path serverKeyStore = keyStore(dir, "server", "client.test");
        Map<String, Object> serverConfig = Map.of(
            "spec.name", "ClientMetadataSsrfTestHttp2Server",
            "micronaut.server.host", "127.0.0.1",
            "micronaut.server.http-version", "2.0",
            "micronaut.server.ssl.enabled", true,
            "micronaut.server.ssl.port", -1,
            "micronaut.server.ssl.key-store.path", "file:" + serverKeyStore,
            "micronaut.server.ssl.key-store.type", "PKCS12",
            "micronaut.server.ssl.key-store.password", PASSWORD);
        Map<String, Object> clientConfig = new HashMap<>(Map.of("test.trust-store", trustStore(dir, serverKeyStore, "server").toString(),
            "micronaut.http.client.alpn-modes", "h2,http/1.1", "micronaut.http.client.plaintext-mode", "H2C"));
        if (!httpVersion.isEmpty()) {
            clientConfig.put("micronaut.http.client.http-version", httpVersion);
        }
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, serverConfig);
             ApplicationContext ctx = run(false, true, true, clientConfig)) {
            ctx.getBean(FakeHostLookup.class).answer("client.test", "127.0.0.1");
            String clientId = "https://client.test:" + server.getPort() + "/client-metadata";
            assertEquals(clientId, ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(clientId).clientId());
            assertEquals(List.of("HTTP_1_1"), server.getApplicationContext().getBean(Http2ServerController.class).versions);
        }
    }

    @Requires(property = "spec.name", value = "ClientMetadataSsrfTestHttp2Server")
    @Controller
    static class Http2ServerController {
        final List<String> versions = new CopyOnWriteArrayList<>();

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = "/client-metadata", produces = MediaType.APPLICATION_JSON)
        String clientMetadata(HttpRequest<?> request) {
            versions.add(request.getHttpVersion().name());
            return "{\"client_id\":\"https://" + request.getHeaders().get("Host") + "/client-metadata\"}";
        }
    }

    /**
     * The client certificate and the trust settings of the default HTTP client are not used for the hosts of client
     * identifiers.
     */
    @Test
    void doesNotUseTheTlsSettingsOfTheDefaultClient(@TempDir Path dir) throws Exception {
        Path serverKeyStore = keyStore(dir, "server", "client.test");
        Path clientKeyStore = keyStore(dir, "client", "application.test");
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpsServer server = httpsServer(serverKeyStore, seen);
        int port = server.getAddress().getPort();
        Map<String, Object> defaultClientTls = Map.of(
            "micronaut.http.client.ssl.insecure-trust-all-certificates", true,
            "micronaut.http.client.ssl.key-store.path", "file:" + clientKeyStore,
            "micronaut.http.client.ssl.key-store.type", "PKCS12",
            "micronaut.http.client.ssl.key-store.password", PASSWORD);
        try (ApplicationContext ctx = run(false, true, true, defaultClientTls)) {
            ctx.getBean(FakeHostLookup.class).answer("client.test", "127.0.0.1");
            String clientId = "https://client.test:" + port + "/client-metadata";

            HttpClientConfiguration defaultConfiguration = ctx.getBean(HttpClientConfiguration.class);
            SslConfiguration defaultSsl = defaultConfiguration.getSslConfiguration();

            // control: the default client presents its certificate, and trusts the certificate of the server
            assertTrue(ctx.getBean(HttpClient.class).toBlocking().retrieve("https://127.0.0.1:" + port + "/client-metadata").contains("client_id"));
            assertEquals(List.of("127.0.0.1:" + port + "  CN=application.test"), seen);

            // the certificate of the server is not trusted by the JDK
            assertUnreachable(ctx, clientId);
            assertEquals(1, seen.size());

            // the default client, and its configuration, are unchanged
            assertSame(defaultSsl, defaultConfiguration.getSslConfiguration());
            assertTrue(((ClientSslConfiguration) defaultSsl).isInsecureTrustAllCertificates());
            ctx.getBean(HttpClient.class).toBlocking().retrieve("https://127.0.0.1:" + port + "/client-metadata");
            assertEquals(List.of("127.0.0.1:" + port + "  CN=application.test", "127.0.0.1:" + port + "  CN=application.test"), seen);
        }
        try (ApplicationContext ctx = run(false, true, true, Map.of("test.trust-store", trustStore(dir, serverKeyStore, "server").toString(),
            "micronaut.http.client.ssl.key-store.path", "file:" + clientKeyStore,
            "micronaut.http.client.ssl.key-store.type", "PKCS12",
            "micronaut.http.client.ssl.key-store.password", PASSWORD))) {
            ctx.getBean(FakeHostLookup.class).answer("client.test", "127.0.0.1");
            String clientId = "https://client.test:" + port + "/client-metadata";
            assertEquals(clientId, ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(clientId).clientId());
            assertEquals("client.test:" + port + " client.test none", seen.getLast());
        } finally {
            server.stop(0);
        }
    }

    /**
     * Accepts any client certificate, so that the server can tell whether one was presented.
     */
    private static final class AnyClientCertificate implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("not a client");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    /**
     * Trusts the certificate of the test server, as the JDK does not.
     */
    @Requires(property = "test.trust-store")
    @Requires(property = "spec.name", value = "ClientMetadataSsrfTest")
    @Replaces(DefaultClientMetadataSsl.class)
    @Singleton
    static class TestServerSsl implements ClientMetadataSsl {
        private final String trustStore;

        TestServerSsl(@Property(name = "test.trust-store") String trustStore) {
            this.trustStore = trustStore;
        }

        @Override
        public SslConfiguration sslConfiguration() {
            ClientSslConfiguration configuration = new ClientSslConfiguration();
            SslConfiguration.TrustStoreConfiguration trust = new SslConfiguration.TrustStoreConfiguration();
            trust.setPath("file:" + trustStore);
            trust.setType("PKCS12");
            trust.setPassword(PASSWORD);
            configuration.setTrustStore(trust);
            return configuration;
        }
    }

    /**
     * Records the addresses sockets are asked to connect to, and lets them connect only to loopback.
     */
    @Requires(property = "spec.name", value = "ClientMetadataSsrfTest")
    @Singleton
    static class ConnectionInterceptor implements BeanCreatedEventListener<NettyClientCustomizer.Registry>, NettyClientCustomizer {
        final List<SocketAddress> addresses = new CopyOnWriteArrayList<>();

        static List<SocketAddress> of(ApplicationContext ctx) {
            return ctx.getBean(ConnectionInterceptor.class).addresses;
        }

        @Override
        public NettyClientCustomizer.Registry onCreated(BeanCreatedEvent<NettyClientCustomizer.Registry> event) {
            event.getBean().register(this);
            return event.getBean();
        }

        /**
         * Called right before the connection is made. The handlers of a channel are added too late to intercept it.
         */
        @Override
        public NettyClientCustomizer specializeForBootstrap(Bootstrap bootstrap) {
            ChannelHandler handler = bootstrap.config().handler();
            bootstrap.handler(new ChannelInitializer<>() {
                @Override
                protected void initChannel(Channel channel) {
                    channel.pipeline().addLast(new Interceptor(), handler);
                }
            });
            return this;
        }

        private final class Interceptor extends ChannelOutboundHandlerAdapter {
            @Override
            public void connect(ChannelHandlerContext ctx, SocketAddress remote, SocketAddress local, ChannelPromise promise) throws Exception {
                addresses.add(remote);
                if (remote instanceof InetSocketAddress address && !address.isUnresolved() && address.getAddress().isLoopbackAddress()) {
                    super.connect(ctx, remote, local, promise);
                } else {
                    promise.setFailure(new ConnectException("intercepted"));
                }
            }
        }
    }

    @Requires(property = "spec.name", value = "ClientMetadataSsrfTest")
    @Singleton
    static class CreatedClients implements BeanCreatedEventListener<HttpClient> {
        final List<HttpClient> clients = new CopyOnWriteArrayList<>();

        @Override
        public HttpClient onCreated(BeanCreatedEvent<HttpClient> event) {
            clients.add(event.getBean());
            return event.getBean();
        }
    }

    @Requires(property = "test.credentials-filter")
    @Requires(property = "spec.name", value = "ClientMetadataSsrfTest")
    @ClientFilter("/**")
    static class CredentialsFilter {
        @RequestFilter
        void filter(MutableHttpRequest<?> request) {
            request.getParameters().add("api_key", "fixture");
            request.bearerAuth("token-fixture-not-a-secret").header("Cookie", "a=b").header("X-API-Key", "fixture").header("Host", "virtual-host.test");
        }
    }

    /**
     * Uses the same API as the client credentials filter.
     */
    @Requires(property = "test.credentials-filter")
    @Requires(property = "spec.name", value = "ClientMetadataSsrfTest")
    @Filter(Filter.MATCH_ALL_PATTERN)
    static class LegacyCredentialsFilter implements HttpClientFilter {
        @Override
        public Publisher<? extends HttpResponse<?>> doFilter(MutableHttpRequest<?> request, ClientFilterChain chain) {
            request.uri(UriBuilder.of(request.getUri()).queryParam("legacy_key", "fixture").build());
            return chain.proceed(request.header("X-Legacy-Token", "token-fixture-not-a-secret"));
        }
    }

    /**
     * Answers the configured addresses in order, the last one forever. Anything else goes to the JDK.
     */
    @Requires(property = "spec.name", value = "ClientMetadataSsrfTest")
    @Replaces(DefaultHostLookup.class)
    @Singleton
    static class FakeHostLookup implements HostLookup {
        final List<String> lookups = new CopyOnWriteArrayList<>();
        volatile boolean slow;
        private final Map<String, Deque<List<InetAddress>>> answers = new HashMap<>();

        synchronized void answer(String host, String... addresses) {
            answers.computeIfAbsent(host, k -> new ArrayDeque<>()).add(Stream.of(addresses).map(InetAddress::ofLiteral).toList());
        }

        @Override
        public List<InetAddress> lookup(String host) throws UnknownHostException {
            lookups.add(host);
            if (slow) {
                try {
                    Thread.sleep(8_000);
                } catch (InterruptedException _) {
                    Thread.currentThread().interrupt();
                }
            }
            synchronized (this) {
                Deque<List<InetAddress>> configured = answers.get(host);
                if (configured != null) {
                    return configured.size() > 1 ? configured.poll() : configured.peek();
                }
            }
            if (host.endsWith(".test")) {
                throw new UnknownHostException(host);
            }
            return new DefaultHostLookup().lookup(host);
        }
    }
}
