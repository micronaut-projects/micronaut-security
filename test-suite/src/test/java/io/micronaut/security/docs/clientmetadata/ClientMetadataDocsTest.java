package io.micronaut.security.docs.clientmetadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.errors.IssuingAnAccessTokenErrorCode;
import io.micronaut.security.errors.OauthErrorResponseException;
import io.micronaut.security.oauth2.client.metadata.ClientMetadata;
import io.micronaut.security.oauth2.client.metadata.ClientMetadataHttpClient;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.oauth2.client.metadata.ReactiveClientMetadataHttpClient;
import io.micronaut.security.rules.SecurityRule;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests of the samples of the Client ID Metadata Documents page of the guide. No request leaves the machine: the replacement
 * answers from memory, and the default client rejects the URLs below before any lookup.
 */
class ClientMetadataDocsTest {

    private static final String CLIENT_ID = "https://client.example.org/client-metadata.json";

    @Test
    void theReplacementIsUsedByBothClients() {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of("spec.name", "ClientMetadataDocsTestReplacement"))) {
            assertInstanceOf(PreRegisteredClientMetadataHttpClient.class, ctx.getBean(ReactiveClientMetadataHttpClient.class));
            ClientMetadata metadata = Mono.from(ctx.getBean(ClientRegistration.class).register(CLIENT_ID)).block();
            assertEquals("Example Client", metadata.clientName());
            assertEquals("Example Client", ctx.getBean(BlockingClientRegistration.class).clientName(CLIENT_ID));

            OauthErrorResponseException e = assertThrows(OauthErrorResponseException.class,
                () -> Mono.from(ctx.getBean(ClientRegistration.class).register("https://other.example.org/client-metadata.json")).block());
            assertEquals(IssuingAnAccessTokenErrorCode.INVALID_CLIENT, e.getError());
        }
    }

    @Test
    void theDefaultClientRejectsAnInvalidClientIdentifier() {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of("spec.name", "ClientMetadataDocsTest"))) {
            // plain http is rejected before any lookup
            OauthErrorResponseException e = assertThrows(OauthErrorResponseException.class,
                () -> Mono.from(ctx.getBean(ClientRegistration.class).register("http://client.example.org/client-metadata.json")).block());
            assertEquals(IssuingAnAccessTokenErrorCode.INVALID_CLIENT, e.getError());
            InvalidClientMetadataException blocking = assertThrows(InvalidClientMetadataException.class,
                () -> ctx.getBean(ClientMetadataHttpClient.class).clientMetadata("https://client.example.org/"));
            assertEquals(Reason.INVALID_CLIENT_ID_URL, blocking.getReason());
            assertNull(blocking.getStatus());
        }
    }

    /**
     * The exception handler of Micronaut Security answers the endpoint with an OAuth 2.0 error response.
     */
    @Test
    void theEndpointAnswersInvalidClient() {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", "ClientMetadataDocsTestReplacement"));
             HttpClient client = HttpClient.create(server.getURL())) {
            BlockingHttpClient blocking = client.toBlocking();
            assertEquals("Example Client", blocking.retrieve(HttpRequest.GET("/clients?client_id=" + CLIENT_ID)));

            HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
                () -> blocking.exchange(HttpRequest.GET("/clients?client_id=https://other.example.org/client-metadata.json"), Map.class));
            assertEquals(HttpStatus.BAD_REQUEST, e.getStatus());
            assertEquals(Map.of("error", "invalid_client"), e.getResponse().getBody(Map.class).orElseThrow());
        }
    }

    @Test
    void transientFailures() {
        // a timeout cannot be told from an address the policy rejects
        assertFalse(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.UNREACHABLE, "message")));
        assertTrue(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.UNEXPECTED_STATUS, "message", null, null, 503)));
        assertTrue(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.UNEXPECTED_STATUS, "message", null, null, 429)));
        assertFalse(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.UNEXPECTED_STATUS, "message", null, null, 404)));
        assertFalse(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.CLIENT_ID_MISMATCH, "message")));
    }

    @Test
    void builder() {
        //tag::builder[]
        ClientMetadata metadata = ClientMetadata.builder()
            .clientId("https://client.example.org/client-metadata.json")
            .clientName("Example Client")
            .redirectUris(List.of("https://client.example.org/callback"))
            .tokenEndpointAuthMethodsSupported(List.of("private_key_jwt"))
            .jwksUri("https://client.example.org/jwks.json")
            .build();
        //end::builder[]
        assertEquals("Example Client", metadata.clientName());
        assertNull(metadata.softwareStatement());
    }

    @Test
    void normalizesIndieAuthClientIdentifiers() {
        Map<String, String> normalized = new LinkedHashMap<>();
        normalized.put("https://app.example.com", "https://app.example.com/");
        normalized.put("https://app.example.com:8443", "https://app.example.com:8443/");
        normalized.put("https://app.example.com/", "https://app.example.com/");
        normalized.put("https://app.example.com/client.json", "https://app.example.com/client.json");
        normalized.put("https://app.example.com/app/", "https://app.example.com/app/");
        normalized.put("https://app.example.com?x=1", "https://app.example.com?x=1");
        normalized.put("https://app.example.com#f", "https://app.example.com#f");
        normalized.put("https://app.example.com?", "https://app.example.com?");
        normalized.put("https://app.example.com#", "https://app.example.com#");
        normalized.put("app.example.com", "app.example.com");
        normalized.put("mailto:a@example.com", "mailto:a@example.com");
        normalized.put("https://app.example.com/a b", "https://app.example.com/a b");
        normalized.put("HTTP://app.example.com", "HTTP://app.example.com/");
        normalized.put("http://127.0.0.1:8080", "http://127.0.0.1:8080/");
        normalized.put("", "");
        normalized.put("//evil.example", "//evil.example");
        normalized.put("javascript://x", "javascript://x");
        normalized.put("ftp://app.example.com", "ftp://app.example.com");
        normalized.put("https://user@app.example.com", "https://user@app.example.com");
        normalized.put("https://app.example.com:", "https://app.example.com:");
        normalized.put("https://app_example.com", "https://app_example.com");
        normalized.forEach((clientId, expected) -> {
            assertEquals(expected, IndieAuthClientIds.normalize(clientId), clientId);
            assertEquals(expected, IndieAuthClientIds.normalize(expected), expected);
        });
        assertNull(IndieAuthClientIds.normalize(null));
    }

    /**
     * A normalized IndieAuth client identifier with an empty path is fetched with allow-root-path, from a server on the
     * loopback address, which allow-loopback allows as the client runs on it.
     */
    @Test
    void theNormalizedClientIdentifierIsFetched() {
        Map<String, Object> config = Map.of(
            "spec.name", "ClientMetadataDocsTestRootPath",
            "micronaut.server.host", "127.0.0.1",
            "micronaut.security.oauth2.client-metadata.allow-root-path", true,
            "micronaut.security.oauth2.client-metadata.allow-http", true,
            "micronaut.security.oauth2.client-metadata.allow-custom-ports", true,
            "micronaut.security.oauth2.client-metadata.allow-loopback", true);
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config)) {
            String clientId = IndieAuthClientIds.normalize("http://127.0.0.1:" + server.getPort());
            assertEquals("http://127.0.0.1:" + server.getPort() + "/", clientId);
            assertEquals(clientId, server.getApplicationContext().getBean(ClientMetadataHttpClient.class).clientMetadata(clientId).clientId());
        }
    }

    @Requires(property = "spec.name", value = "ClientMetadataDocsTestRootPath")
    @Controller
    static class HomePageController {
        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = "/", produces = MediaType.APPLICATION_JSON)
        String home(HttpRequest<?> request) {
            return "{\"client_id\":\"http://" + request.getHeaders().get("Host") + "/\"}";
        }
    }
}
