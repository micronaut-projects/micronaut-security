package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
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
 * Functional test of {@link ClientMetadataHttpClient} and {@link ReactiveClientMetadataHttpClient}, which fetch a copy
 * of a real world client metadata document from the embedded server.
 */
@Property(name = "spec.name", value = "ClientMetadataHttpClientTest")
@MicronautTest
class ClientMetadataHttpClientTest {

    private static final String METADATA_PATH = "/oauth/claude-code-client-metadata";
    private static final String REDIRECTING_PATH = "/oauth/redirecting-client-metadata";

    @Test
    void blockingClientFetchesRealWorldClientMetadata(EmbeddedServer server, ClientMetadataHttpClient client) {
        assertClaudeCodeClientMetadata(client.clientMetadata(server.getURL() + METADATA_PATH));
    }

    @Test
    void reactiveClientFetchesRealWorldClientMetadata(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        assertClaudeCodeClientMetadata(Mono.from(client.clientMetadata(server.getURL() + METADATA_PATH)).block());
    }

    @Test
    void doesNotFollowRedirects(EmbeddedServer server, ReactiveClientMetadataHttpClient client, RequestCounter counter) {
        int before = counter.metadataRequests.get();
        Mono.from(client.clientMetadata(server.getURL() + REDIRECTING_PATH)).onErrorComplete().block();
        assertEquals(before, counter.metadataRequests.get(), "The redirect target must not be requested");
    }

    @ParameterizedTest
    @EmptySource
    @ValueSource(strings = {"not a url", "client-id", "/oauth/claude-code-client-metadata", "file:///etc/passwd", "ftp://example.org/metadata", "https:///metadata"})
    void rejectsClientIdentifiersWhichAreNotAbsoluteHttpUrls(String clientId, ReactiveClientMetadataHttpClient client) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Mono.from(client.clientMetadata(clientId)).block());
        assertEquals("client identifier " + clientId + " is not an absolute HTTP or HTTPS URL", e.getMessage());
    }

    private static void assertClaudeCodeClientMetadata(ClientMetadata metadata) {
        assertEquals(new ClientMetadata(
            List.of("http://localhost/callback", "http://127.0.0.1/callback"),
            "none",
            List.of("authorization_code", "refresh_token"),
            List.of("code"),
            "Claude Code",
            "https://claude.ai",
            null, null, null, null, null, null, null, null, null), metadata);
    }

    @Requires(property = "spec.name", value = "ClientMetadataHttpClientTest")
    @Singleton
    static class RequestCounter {
        final AtomicInteger metadataRequests = new AtomicInteger();
    }

    /**
     * @see <a href="https://claude.ai/oauth/claude-code-client-metadata">Claude Code Client Metadata</a>
     */
    @Requires(property = "spec.name", value = "ClientMetadataHttpClientTest")
    @Controller
    static class ClaudeController {
        private static final String JSON = """
            {"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code","client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}""";

        private final RequestCounter counter;

        ClaudeController(RequestCounter counter) {
            this.counter = counter;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(METADATA_PATH)
        String clientMetadata() {
            counter.metadataRequests.incrementAndGet();
            return JSON;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(REDIRECTING_PATH)
        HttpResponse<?> redirectingClientMetadata() {
            return HttpResponse.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, METADATA_PATH);
        }
    }
}
