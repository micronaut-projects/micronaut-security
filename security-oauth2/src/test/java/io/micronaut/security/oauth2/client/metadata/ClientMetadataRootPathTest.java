package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * With allow-root-path, the client metadata document of an IndieAuth client, published at its home page, is fetched.
 */
@Property(name = "spec.name", value = "ClientMetadataRootPathTest")
@Property(name = "micronaut.security.oauth2.client-metadata.allow-root-path", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-http", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-custom-ports", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-loopback", value = StringUtils.TRUE)
@Property(name = "micronaut.server.host", value = "localhost")
@Property(name = "test.loopback-server", value = "127.0.0.1,::1")
@MicronautTest
class ClientMetadataRootPathTest {

    private static final String PATH_REQUIRED = "The client identifier URL has no path; it must have at least the path /";

    @BeforeEach
    void reset(HomePage homePage) {
        homePage.requests.set(0);
        homePage.withoutSlash = false;
        homePage.answer = "document";
        homePage.accept.clear();
    }

    @Test
    void fetchesTheDocumentAtTheRootPath(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient, HomePage homePage) {
        String clientId = server.getURL() + "/";
        assertEquals(clientId, Mono.from(client.clientMetadata(clientId)).block().clientId());
        assertEquals("IndieAuth client", blockingClient.clientMetadata(clientId).clientName());
        assertEquals(2, homePage.requests.get());
        assertEquals(List.of(MediaType.APPLICATION_JSON, MediaType.APPLICATION_JSON), homePage.accept);
    }

    /**
     * The other rules of the client apply to the path / too: redirects are not followed, and only JSON is read.
     */
    @Test
    void theRulesOfTheResponseStillApply(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient, HomePage homePage) {
        String clientId = server.getURL() + "/";
        homePage.answer = "redirect";
        assertEquals(Reason.REDIRECT, assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)).getReason());
        homePage.answer = "html";
        assertEquals(Reason.UNSUPPORTED_CONTENT_TYPE, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()).getReason());
        assertEquals(2, homePage.requests.get());
    }

    @Test
    void rejectsAnEmptyPathWithoutARequest(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient, HomePage homePage) {
        String clientId = server.getURL().toString();
        for (InvalidClientMetadataException e : List.of(
            assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()),
            assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)))) {
            assertEquals(Reason.INVALID_CLIENT_ID_URL, e.getReason());
            assertEquals(PATH_REQUIRED, e.getMessage());
        }
        assertEquals(0, homePage.requests.get());
    }

    /**
     * Simple string comparison: the client_id of the document must have the path / too.
     */
    @Test
    void theClientIdOfTheDocumentMustHaveTheRootPath(EmbeddedServer server, ReactiveClientMetadataHttpClient client, HomePage homePage) {
        homePage.withoutSlash = true;
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(server.getURL() + "/")).block());
        assertEquals(Reason.CLIENT_ID_MISMATCH, e.getReason());
        assertEquals(server.getURL().toString(), e.getDocumentClientId());
    }

    @Test
    void rejectsAQueryOnTheRootPathWithoutARequest(EmbeddedServer server, ClientMetadataHttpClient blockingClient, HomePage homePage) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(server.getURL() + "/?a=b"));
        assertEquals(Reason.INVALID_CLIENT_ID_URL, e.getReason());
        assertEquals("The client identifier URL must not contain a query", e.getMessage());
        assertEquals(0, homePage.requests.get());
    }

    /**
     * The URLs are valid with allow-root-path and allow-custom-ports, so the rejection comes from the address check: a server
     * listens on the loopback address, and no connection reaches it. Only loopback addresses are used, so that nothing
     * else can be connected to even if the address check were broken.
     */
    @Test
    void theAddressCheckStillApplies() throws IOException {
        Map<String, Object> config = Map.of(
            "micronaut.security.oauth2.client-metadata.allow-root-path", true,
            "micronaut.security.oauth2.client-metadata.allow-custom-ports", true);
        for (String address : List.of("127.0.0.1", "::1")) {
            try (ServerSocket target = new ServerSocket(0, 50, InetAddress.ofLiteral(address));
                 ApplicationContext ctx = ApplicationContext.run(config)) {
                target.setSoTimeout(200);
                String host = address.contains(":") ? "[" + address + "]" : address;
                String clientId = "https://" + host + ":" + target.getLocalPort() + "/";
                InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
                    () -> ctx.getBean(ClientMetadataHttpClient.class).clientMetadata(clientId));
                assertEquals(Reason.UNREACHABLE, e.getReason(), clientId);
                assertThrows(SocketTimeoutException.class, () -> target.accept().close(), "no connection to " + clientId);
            }
        }
    }

    @Requires(property = "spec.name", value = "ClientMetadataRootPathTest")
    @Singleton
    static class HomePage {
        final AtomicInteger requests = new AtomicInteger();
        final List<String> accept = new CopyOnWriteArrayList<>();
        volatile boolean withoutSlash;
        volatile String answer = "document";
    }

    @Requires(property = "spec.name", value = "ClientMetadataRootPathTest")
    @Controller
    static class HomePageController {
        private final EmbeddedServer embeddedServer;
        private final HomePage homePage;

        HomePageController(EmbeddedServer embeddedServer, HomePage homePage) {
            this.embeddedServer = embeddedServer;
            this.homePage = homePage;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get("/")
        HttpResponse<?> home(HttpRequest<?> request) {
            homePage.requests.incrementAndGet();
            homePage.accept.addAll(request.getHeaders().getAll(HttpHeaders.ACCEPT));
            String clientId = embeddedServer.getURL() + (homePage.withoutSlash ? "" : "/");
            return switch (homePage.answer) {
                case "redirect" -> HttpResponse.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/client-metadata.json");
                case "html" -> HttpResponse.ok("<!doctype html><title>IndieAuth client</title>").contentType(MediaType.TEXT_HTML_TYPE);
                default -> HttpResponse.ok("{\"client_id\":\"" + clientId + "\",\"client_name\":\"IndieAuth client\",\"redirect_uris\":[\""
                    + embeddedServer.getURL() + "/callback\"]}").contentType(MediaType.APPLICATION_JSON_TYPE);
            };
        }
    }
}
