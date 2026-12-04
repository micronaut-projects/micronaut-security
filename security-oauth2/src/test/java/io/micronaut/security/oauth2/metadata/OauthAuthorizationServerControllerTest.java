package io.micronaut.security.oauth2.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.json.JSONException;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Property(name = "spec.name", value = OauthAuthorizationServerControllerTest.SPEC_NAME)
@Property(name = "micronaut.security.endpoints.oauth-authorization-server.enabled", value = StringUtils.TRUE)
@MicronautTest
class OauthAuthorizationServerControllerTest {

    static final String SPEC_NAME = "OauthAuthorizationServerControllerTest";

    /**
     * Example response from <a href="https://datatracker.ietf.org/doc/html/rfc8414#section-3.2">RFC 8414 Section 3.2</a>, without the OpenID Connect {@code userinfo_endpoint}.
     */
    private static final String EXPECTED_JSON = """
        {
          "issuer": "https://server.example.com",
          "authorization_endpoint": "https://server.example.com/authorize",
          "token_endpoint": "https://server.example.com/token",
          "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"],
          "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256"],
          "jwks_uri": "https://server.example.com/jwks.json",
          "registration_endpoint": "https://server.example.com/register",
          "scopes_supported": ["openid", "profile", "email", "address", "phone", "offline_access"],
          "response_types_supported": ["code", "code token"],
          "service_documentation": "http://server.example.com/service_documentation.html",
          "ui_locales_supported": ["en-US", "en-GB", "en-CA", "fr-FR", "fr-CA"]
        }
        """;

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Test
    void metadataIsExposedAnonymouslyAtTheWellKnownPath() throws JSONException {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpResponse<String> response = assertDoesNotThrow(() ->
            client.exchange(HttpRequest.GET("/.well-known/oauth-authorization-server"), String.class));

        assertEquals(HttpStatus.OK, response.getStatus());
        assertEquals(MediaType.APPLICATION_JSON_TYPE.getName(), response.getContentType().orElseThrow().getName());
        JSONAssert.assertEquals(EXPECTED_JSON, response.body(), true);
    }

    @Test
    void controllerIsDisabledByDefault() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME))) {
            assertFalse(context.containsBean(OauthAuthorizationServerController.class));
        }
    }

    @Test
    void controllerIsNotLoadedWhenDisabled() {
        Map<String, Object> configuration = Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.security.endpoints.oauth-authorization-server.enabled", StringUtils.FALSE);
        try (ApplicationContext context = ApplicationContext.run(configuration)) {
            assertFalse(context.containsBean(OauthAuthorizationServerController.class));
        }
    }

    @Test
    void pathIsConfigurable() throws JSONException {
        Map<String, Object> configuration = Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.security.endpoints.oauth-authorization-server.enabled", StringUtils.TRUE,
            "micronaut.security.endpoints.oauth-authorization-server.path", "/.well-known/oauth-authorization-server/tenant1");
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, configuration);
             HttpClient client = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            assertTrue(server.getApplicationContext().containsBean(OauthAuthorizationServerController.class));
            String json = assertDoesNotThrow(() ->
                client.toBlocking().retrieve(HttpRequest.GET("/.well-known/oauth-authorization-server/tenant1")));
            JSONAssert.assertEquals(EXPECTED_JSON, json, true);
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Factory
    static class OauthAuthorizationServerMetadataFactoryReplacement {

        @Replaces(OauthAuthorizationServerMetadata.class)
        @Singleton
        OauthAuthorizationServerMetadata authorizationServerMetadata() {
            return OauthAuthorizationServerMetadata.builder()
                .issuer("https://server.example.com")
                .authorizationEndpoint("https://server.example.com/authorize")
                .tokenEndpoint("https://server.example.com/token")
                .tokenEndpointAuthMethodsSupported(List.of("client_secret_basic", "private_key_jwt"))
                .tokenEndpointAuthSigningAlgValuesSupported(List.of("RS256", "ES256"))
                .jwksUri("https://server.example.com/jwks.json")
                .registrationEndpoint("https://server.example.com/register")
                .scopesSupported(List.of("openid", "profile", "email", "address", "phone", "offline_access"))
                .responseTypesSupported(List.of("code", "code token"))
                .serviceDocumentation("http://server.example.com/service_documentation.html")
                .uiLocalesSupported(List.of("en-US", "en-GB", "en-CA", "fr-FR", "fr-CA"))
                .build();
        }
    }
}
