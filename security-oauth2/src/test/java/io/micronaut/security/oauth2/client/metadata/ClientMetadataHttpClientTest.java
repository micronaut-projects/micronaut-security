package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.exceptions.HttpClientException;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Functional test of {@link ClientMetadataHttpClient} and {@link ReactiveClientMetadataHttpClient}, which fetch client
 * metadata documents from the embedded server.
 */
@Property(name = "spec.name", value = "ClientMetadataHttpClientTest")
@MicronautTest
class ClientMetadataHttpClientTest {

    private static final String METADATA_PATH = "/oauth/client-metadata";
    private static final String CLAUDE_CODE_METADATA_PATH = "/oauth/claude-code-client-metadata";
    private static final String MISSING_CLIENT_ID_PATH = "/oauth/missing-client-id";
    private static final String REDIRECTING_PATH = "/oauth/redirecting-client-metadata";
    private static final String SERVER_ERROR_PATH = "/oauth/server-error";
    private static final String MALFORMED_PATH = "/oauth/malformed-client-metadata";

    private static final String CLIENT_ID_MISMATCH = "The client_id of the client metadata document is not equal to the URL it was fetched from";

    @Test
    void blockingClientFetchesClientMetadata(EmbeddedServer server, ClientMetadataHttpClient client) {
        String clientId = server.getURL() + METADATA_PATH;
        assertEquals(expectedMetadata(clientId), client.clientMetadata(clientId));
    }

    @Test
    void reactiveClientFetchesClientMetadata(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        String clientId = server.getURL() + METADATA_PATH;
        assertEquals(expectedMetadata(clientId), Mono.from(client.clientMetadata(clientId)).block());
    }

    /**
     * The real world Claude Code document declares {@code https://claude.ai/oauth/claude-code-client-metadata} as its
     * client_id, which is not the URL of the copy served by the embedded server.
     */
    @Test
    void rejectsDocumentWhoseClientIdIsNotTheUrlItWasFetchedFrom(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        IllegalStateException e = assertThrows(IllegalStateException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + CLAUDE_CODE_METADATA_PATH)).block());
        assertEquals(CLIENT_ID_MISMATCH, e.getMessage());
    }

    @Test
    void rejectsDocumentWithoutClientId(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        IllegalStateException e = assertThrows(IllegalStateException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + MISSING_CLIENT_ID_PATH)).block());
        assertEquals(CLIENT_ID_MISMATCH, e.getMessage());
    }

    @Test
    void blockingClientPropagatesErrors(EmbeddedServer server, ClientMetadataHttpClient client) {
        IllegalStateException e = assertThrows(IllegalStateException.class,
            () -> client.clientMetadata(server.getURL() + CLAUDE_CODE_METADATA_PATH));
        assertEquals(CLIENT_ID_MISMATCH, e.getMessage());
    }

    @Test
    void doesNotFollowRedirects(EmbeddedServer server, ReactiveClientMetadataHttpClient client, RequestCounter counter) {
        int redirectsBefore = counter.redirectingRequests.get();
        int metadataBefore = counter.metadataRequests.get();
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + REDIRECTING_PATH)).block());
        assertEquals(HttpStatus.FOUND, e.getStatus());
        assertEquals(redirectsBefore + 1, counter.redirectingRequests.get());
        assertEquals(metadataBefore, counter.metadataRequests.get(), "The redirect target must not be requested");
    }

    @Test
    void signalsErrorStatus(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + SERVER_ERROR_PATH)).block());
        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, e.getStatus());
    }

    @Test
    void signalsMalformedDocument(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        assertThrows(HttpClientException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + MALFORMED_PATH)).block());
    }

    @ParameterizedTest
    @EmptySource
    @ValueSource(strings = {
        "not a url",
        "client-id",
        "/oauth/client-metadata",
        "file:///etc/passwd",
        "ftp://example.org/client-metadata",
        "https:///client-metadata",
        "https://example.org",
        "https://example.org/",
        "https://user:password@example.org/client-metadata",
        "https://example.org/client-metadata#fragment",
        "https://example.org/./client-metadata",
        "https://example.org/oauth/../client-metadata",
        "https://example.org/oauth/%2e%2e/client-metadata",
        "https://example.org/oauth/.."
    })
    void rejectsClientIdentifiersWhichAreNotClientMetadataDocumentUrls(String clientId, ReactiveClientMetadataHttpClient client) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Mono.from(client.clientMetadata(clientId)).block());
        assertEquals("The client identifier is not a valid client metadata document URL", e.getMessage());
    }

    @Test
    void blockingClientRejectsEmptyPublisher() {
        ClientMetadataHttpClient client = new DefaultClientMetadataHttpClient(clientId -> Mono.empty());
        IllegalStateException e = assertThrows(IllegalStateException.class,
            () -> client.clientMetadata("https://example.org/client-metadata"));
        assertEquals("No client metadata document was returned", e.getMessage());
    }

    private static ClientMetadata expectedMetadata(String clientId) {
        return new ClientMetadata(
            clientId,
            List.of("http://localhost/callback", "http://127.0.0.1/callback"),
            "none",
            List.of("authorization_code", "refresh_token"),
            List.of("code"),
            "Claude Code",
            "https://claude.ai",
            null, null, null, null, null, null, null, null, null);
    }

    @Requires(property = "spec.name", value = "ClientMetadataHttpClientTest")
    @Singleton
    static class RequestCounter {
        final AtomicInteger metadataRequests = new AtomicInteger();
        final AtomicInteger redirectingRequests = new AtomicInteger();
    }

    @Requires(property = "spec.name", value = "ClientMetadataHttpClientTest")
    @Controller
    static class ClientMetadataController {
        /**
         * Copy of the real world Claude Code client metadata document.
         *
         * @see <a href="https://claude.ai/oauth/claude-code-client-metadata">Claude Code Client Metadata</a>
         */
        private static final String CLAUDE_CODE_JSON = """
            {"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code","client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}""";

        private final RequestCounter counter;
        private final EmbeddedServer embeddedServer;

        ClientMetadataController(RequestCounter counter, EmbeddedServer embeddedServer) {
            this.counter = counter;
            this.embeddedServer = embeddedServer;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(METADATA_PATH)
        String clientMetadata() {
            counter.metadataRequests.incrementAndGet();
            return CLAUDE_CODE_JSON.replace("https://claude.ai/oauth/claude-code-client-metadata", embeddedServer.getURL() + METADATA_PATH);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(CLAUDE_CODE_METADATA_PATH)
        String claudeCodeClientMetadata() {
            return CLAUDE_CODE_JSON;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(MISSING_CLIENT_ID_PATH)
        String missingClientId() {
            return CLAUDE_CODE_JSON.replace("\"client_id\":\"https://claude.ai/oauth/claude-code-client-metadata\",", "");
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(REDIRECTING_PATH)
        HttpResponse<?> redirectingClientMetadata() {
            counter.redirectingRequests.incrementAndGet();
            return HttpResponse.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, METADATA_PATH);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(SERVER_ERROR_PATH)
        HttpResponse<?> serverError() {
            return HttpResponse.serverError();
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = MALFORMED_PATH, produces = MediaType.APPLICATION_JSON)
        String malformedClientMetadata() {
            return "{\"client_id\": [";
        }
    }
}
