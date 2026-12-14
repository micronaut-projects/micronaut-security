package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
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

import java.util.List;
import java.util.Map;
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
    }

    @Test
    void fetchesTheDocumentAtTheRootPath(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient, HomePage homePage) {
        String clientId = server.getURL() + "/";
        assertEquals(clientId, Mono.from(client.clientMetadata(clientId)).block().clientId());
        assertEquals("IndieAuth client", blockingClient.clientMetadata(clientId).clientName());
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
     * The URLs are valid with allow-root-path, so the rejection comes from the address check: no connection is made.
     */
    @Test
    void forbiddenAddressesStayForbidden() {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of("micronaut.security.oauth2.client-metadata.allow-root-path", true))) {
            ClientMetadataHttpClient client = ctx.getBean(ClientMetadataHttpClient.class);
            for (String clientId : List.of("https://127.0.0.1/", "https://[::1]/", "https://10.0.0.1/", "https://169.254.169.254/", "https://[fd00::1]/")) {
                InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class, () -> client.clientMetadata(clientId));
                assertEquals(Reason.UNREACHABLE, e.getReason(), clientId);
            }
        }
    }

    @Requires(property = "spec.name", value = "ClientMetadataRootPathTest")
    @Singleton
    static class HomePage {
        final AtomicInteger requests = new AtomicInteger();
        volatile boolean withoutSlash;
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
        @Get(value = "/", produces = MediaType.APPLICATION_JSON)
        String home() {
            homePage.requests.incrementAndGet();
            String clientId = embeddedServer.getURL() + (homePage.withoutSlash ? "" : "/");
            return "{\"client_id\":\"" + clientId + "\",\"client_name\":\"IndieAuth client\",\"redirect_uris\":[\"" + embeddedServer.getURL() + "/callback\"]}";
        }
    }
}
