package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Functional test which fetches a copy of a real world client metadata document from an embedded server.
 */
class ReactiveClientMetadataHttpClientTest {
    @Test
    void fetchesRealWorldClientMetadata() {
        Map<String, Object> config = Map.of("spec.name", "ReactiveClientMetadataHttpClientTest");
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config)) {
            String clientId = "http://localhost:" + server.getPort() + "/oauth/claude-code-client-metadata";
            ApplicationContext ctx = server.getApplicationContext();
            ReactiveClientMetadataHttpClient client = ctx.getBean(ReactiveClientMetadataHttpClient.class);
            ClientMetadata metadata = Mono.from(client.clientMetadata(clientId)).block();
            assertClientMetadata(metadata);
        }
    }

    void assertClientMetadata(ClientMetadata metadata) {
        assertNotNull(metadata);
        assertEquals("Claude Code", metadata.clientName());
        assertEquals("https://claude.ai", metadata.clientUri());
        assertEquals("none", metadata.tokenEndpointAuthMethod());
        assertNotNull(metadata.redirectUris());
        assertTrue(metadata.redirectUris().contains("http://localhost/callback"));
        assertNotNull(metadata.grantTypes());
        assertTrue(metadata.grantTypes().contains("authorization_code"));
        assertNotNull(metadata.responseTypes());
        assertTrue(metadata.responseTypes().contains("code"));
    }

    /**
     * @see <a href="https://claude.ai/oauth/claude-code-client-metadata">Claude Code Client Metadata</a>
     */
    @Requires(property = "spec.name", value = "ReactiveClientMetadataHttpClientTest")
    @Controller
    static class ClaudeController {
        private static final String JSON = """
            {"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code","client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}""";

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get("/oauth/claude-code-client-metadata")
        String clientMetadata() {
            return JSON;
        }
    }
}
