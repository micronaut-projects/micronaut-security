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
import io.micronaut.core.io.socket.SocketUtils;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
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

    private static final String EMPTY_BODY_PATH = "/oauth/empty-client-metadata";

    private static final String CLIENT_ID_MISMATCH = "The client_id of the client metadata document is not exactly equal to the URL it was fetched from (simple string comparison)";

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
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + CLAUDE_CODE_METADATA_PATH)).block());
        assertEquals(Reason.CLIENT_ID_MISMATCH, e.getReason());
        assertEquals(CLIENT_ID_MISMATCH, e.getMessage());
        assertEquals("https://claude.ai/oauth/claude-code-client-metadata", e.getDocumentClientId());
        assertNull(e.getCause());
    }

    @Test
    void rejectsDocumentWithoutClientId(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + MISSING_CLIENT_ID_PATH)).block());
        assertEquals(Reason.MISSING_CLIENT_ID, e.getReason());
        assertEquals("The client metadata document has no client_id; it must be equal to the URL the document is published at", e.getMessage());
        assertNull(e.getDocumentClientId());
    }

    @Test
    void blockingClientPropagatesErrors(EmbeddedServer server, ClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> client.clientMetadata(server.getURL() + CLAUDE_CODE_METADATA_PATH));
        assertEquals(Reason.CLIENT_ID_MISMATCH, e.getReason());
    }

    /**
     * The HTTP client signals an error for a response without a body, so the reactive client never completes empty.
     */
    @Test
    void signalsEmptyResponse(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + EMPTY_BODY_PATH)).block());
        assertEquals(HttpStatus.NO_CONTENT, e.getStatus());
    }

    @Test
    void doesNotFollowRedirects(EmbeddedServer server, ReactiveClientMetadataHttpClient client, RequestCounter counter) {
        int redirectsBefore = counter.redirectingRequests.get();
        int metadataBefore = counter.metadataRequests.get();
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + REDIRECTING_PATH)).block());
        assertEquals(Reason.REDIRECT, e.getReason());
        assertEquals("The client identifier URL responded with a redirect (302). Redirects are not followed; publish the client metadata document at the client identifier URL itself", e.getMessage());
        HttpClientResponseException cause = assertInstanceOf(HttpClientResponseException.class, e.getCause());
        assertEquals(HttpStatus.FOUND, cause.getStatus());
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
    void signalsConnectionFailure(ReactiveClientMetadataHttpClient client) {
        HttpClientException e = assertThrows(HttpClientException.class,
            () -> Mono.from(client.clientMetadata("http://localhost:" + SocketUtils.findAvailableTcpPort() + METADATA_PATH)).block());
        assertFalse(e instanceof HttpClientResponseException);
    }

    @Test
    void signalsMalformedDocument(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        assertThrows(HttpClientException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + MALFORMED_PATH)).block());
    }

    @ParameterizedTest
    @MethodSource("invalidClientIdentifiers")
    void rejectsClientIdentifiersWhichAreNotClientMetadataDocumentUrls(String clientId, String expectedMessage, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block());
        assertEquals(Reason.INVALID_CLIENT_ID_URL, e.getReason());
        assertEquals(expectedMessage, e.getMessage());
        assertNull(e.getDocumentClientId());
    }

    static Stream<Arguments> invalidClientIdentifiers() {
        String notHttp = "The client identifier must be an absolute http or https URL";
        String noPath = "The client identifier URL has no path; the client metadata document must be published at a path such as /client-metadata.json";
        String dotSegment = "The client identifier URL must not contain '.' or '..' path segments";
        return Stream.of(
            Arguments.of("", "The client identifier is empty; it must be the URL of the client metadata document"),
            Arguments.of("not a url", "The client identifier is not a valid URL; it must be the URL of the client metadata document"),
            Arguments.of("client-id", notHttp),
            Arguments.of("/oauth/client-metadata", notHttp),
            Arguments.of("file:///etc/passwd", notHttp),
            Arguments.of("ftp://example.org/client-metadata", notHttp),
            Arguments.of("https:///client-metadata", "The client identifier URL has no host"),
            Arguments.of("https://user:password@example.org/client-metadata", "The client identifier URL must not contain user information"),
            Arguments.of("https://example.org/client-metadata#fragment", "The client identifier URL must not contain a fragment"),
            Arguments.of("https://example.org", noPath),
            Arguments.of("https://example.org/", noPath),
            Arguments.of("https://example.org/./client-metadata", dotSegment),
            Arguments.of("https://example.org/oauth/../client-metadata", dotSegment),
            Arguments.of("https://example.org/oauth/%2e%2e/client-metadata", dotSegment),
            Arguments.of("https://example.org/oauth/..", dotSegment)
        );
    }

    @Test
    void blockingClientRejectsEmptyPublisher() {
        ClientMetadataHttpClient client = new DefaultClientMetadataHttpClient(clientId -> Mono.empty());
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> client.clientMetadata("https://example.org/client-metadata"));
        assertEquals(Reason.NO_DOCUMENT, e.getReason());
        assertEquals("No client metadata document was returned", e.getMessage());
    }

    private static ClientMetadata expectedMetadata(String clientId) {
        return ClientMetadata.builder()
            .clientId(clientId)
            .redirectUris(List.of("http://localhost/callback", "http://127.0.0.1/callback"))
            .tokenEndpointAuthMethod("none")
            .grantTypes(List.of("authorization_code", "refresh_token"))
            .responseTypes(List.of("code"))
            .clientName("Claude Code")
            .clientUri("https://claude.ai")
            .build();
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
        @Get(EMPTY_BODY_PATH)
        HttpResponse<?> emptyClientMetadata() {
            return HttpResponse.noContent();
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
