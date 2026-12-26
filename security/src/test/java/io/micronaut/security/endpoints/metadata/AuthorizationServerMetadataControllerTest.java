package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthorizationServerMetadataControllerTest {

    private static final String SPEC_NAME = "AuthorizationServerMetadataControllerTest";
    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;
    private static final String ISSUER = "https://as.example.com";

    private static EmbeddedServer server;
    private static HttpClient httpClient;

    @BeforeAll
    static void startServer() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("spec.name", SPEC_NAME);
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".issuer", ISSUER);
        properties.put(PREFIX + ".authorization-endpoint", "/authorize");
        properties.put(PREFIX + ".token-endpoint", "/token");
        properties.put(PREFIX + ".jwks-uri", "https://keys.example.com/jwks.json");
        properties.put(PREFIX + ".registration-endpoint", "/register");
        properties.put(PREFIX + ".scopes-supported", "openid,profile,email");
        properties.put(PREFIX + ".response-types-supported", "code");
        properties.put(PREFIX + ".response-modes-supported", "query,fragment");
        properties.put(PREFIX + ".grant-types-supported", "authorization_code,refresh_token");
        properties.put(PREFIX + ".token-endpoint-auth-methods-supported", "client_secret_basic,private_key_jwt");
        properties.put(PREFIX + ".token-endpoint-auth-signing-alg-values-supported", "RS256,ES256");
        properties.put(PREFIX + ".service-documentation", "https://as.example.com/docs");
        properties.put(PREFIX + ".ui-locales-supported", "en-US,es-ES");
        properties.put(PREFIX + ".op-policy-uri", "https://as.example.com/policy");
        properties.put(PREFIX + ".op-tos-uri", "https://as.example.com/tos");
        properties.put(PREFIX + ".revocation-endpoint", "/revoke");
        properties.put(PREFIX + ".revocation-endpoint-auth-methods-supported", "client_secret_basic");
        properties.put(PREFIX + ".revocation-endpoint-auth-signing-alg-values-supported", "RS256");
        properties.put(PREFIX + ".introspection-endpoint", "/introspect");
        properties.put(PREFIX + ".introspection-endpoint-auth-methods-supported", "client_secret_basic");
        properties.put(PREFIX + ".introspection-endpoint-auth-signing-alg-values-supported", "ES256");
        properties.put(PREFIX + ".code-challenge-methods-supported", "S256");
        server = ApplicationContext.run(EmbeddedServer.class, properties);
        httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL());
    }

    @AfterAll
    static void stopServer() {
        httpClient.close();
        server.close();
    }

    @Test
    void servesConfiguredMetadataAnonymously() throws Exception {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpResponse<String> response = assertDoesNotThrow(() ->
            client.exchange(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH), String.class));
        assertEquals(HttpStatus.OK, response.getStatus());
        assertEquals(MediaType.APPLICATION_JSON_TYPE, response.getContentType().orElseThrow());
        // Caching headers are out of scope for now; this pins the current behaviour and changes when caching is added.
        assertFalse(response.getHeaders().contains(HttpHeaders.CACHE_CONTROL));
        String expected = """
            {
              "issuer": "https://as.example.com",
              "authorization_endpoint": "https://as.example.com/authorize",
              "token_endpoint": "https://as.example.com/token",
              "jwks_uri": "https://keys.example.com/jwks.json",
              "registration_endpoint": "https://as.example.com/register",
              "scopes_supported": ["openid", "profile", "email"],
              "response_types_supported": ["code"],
              "response_modes_supported": ["query", "fragment"],
              "grant_types_supported": ["authorization_code", "refresh_token"],
              "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"],
              "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256"],
              "service_documentation": "https://as.example.com/docs",
              "ui_locales_supported": ["en-US", "es-ES"],
              "op_policy_uri": "https://as.example.com/policy",
              "op_tos_uri": "https://as.example.com/tos",
              "revocation_endpoint": "https://as.example.com/revoke",
              "revocation_endpoint_auth_methods_supported": ["client_secret_basic"],
              "revocation_endpoint_auth_signing_alg_values_supported": ["RS256"],
              "introspection_endpoint": "https://as.example.com/introspect",
              "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
              "introspection_endpoint_auth_signing_alg_values_supported": ["ES256"],
              "code_challenge_methods_supported": ["S256"]
            }""";
        JSONAssert.assertEquals(expected, response.body(), true);

        // RFC 8414 Section 3.3: the issuer value MUST be identical to the configured issuer identifier.
        Map<?, ?> json = server.getApplicationContext().getBean(JsonMapper.class).readValue(response.body(), Map.class);
        assertEquals(ISSUER, json.get("issuer"));
    }

    @Test
    void otherRoutesStillRequireAuthentication() {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(HttpRequest.GET("/secured")));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
    }

    @Test
    void postIsNotRouted() {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(HttpRequest.POST(AuthorizationServerMetadataConfiguration.PATH, "{}")));
        // There is no POST route, so the security filter answers the anonymous request with 401 (reject-not-found).
        // AuthorizationServerMetadataHttpMethodsTest checks the router's 405 with reject-not-found disabled.
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Controller("/secured")
    static class SecuredController {
        @Secured(SecurityRule.IS_AUTHENTICATED)
        @Get
        String index() {
            return "secured";
        }
    }
}
