package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.token.event.RefreshTokenGeneratedEvent;
import io.micronaut.security.token.refresh.RefreshTokenPersistence;
import io.micronaut.security.token.validator.RefreshTokenValidator;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class AuthorizationServerMetadataDerivedEndpointsTest {

    private static final String SPEC_NAME = "AuthorizationServerMetadataDerivedEndpointsTest";
    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;

    @Test
    void tokenAndIntrospectionEndpointsAreDerivedFromTheApplicationEndpoints() throws IOException {
        Map<String, Object> json = fetch(properties("https://as.example.com/tenant1"), AuthorizationServerMetadataConfiguration.PATH + "/tenant1");
        assertEquals("https://as.example.com/tenant1", json.get("issuer"));
        assertEquals("https://as.example.com/oauth/access_token", json.get("token_endpoint"));
        assertEquals(List.of("refresh_token"), json.get("grant_types_supported"));
        assertEquals(List.of("none"), json.get("token_endpoint_auth_methods_supported"));
        assertEquals("https://as.example.com/token_info", json.get("introspection_endpoint"));
    }

    @Test
    void customPathsAndServerContextPathAreHonoured() throws IOException {
        Map<String, Object> properties = properties("https://as.example.com");
        properties.put("micronaut.server.context-path", "/ctx");
        properties.put("micronaut.security.endpoints.oauth.path", "/custom/token");
        properties.put("micronaut.security.endpoints.introspection.path", "/custom/introspect");
        properties.put(PREFIX + ".registration-endpoint", "/register");
        Map<String, Object> json = fetch(properties, "/ctx" + AuthorizationServerMetadataConfiguration.PATH);
        assertEquals("https://as.example.com/ctx/custom/token", json.get("token_endpoint"));
        assertEquals("https://as.example.com/ctx/custom/introspect", json.get("introspection_endpoint"));
        assertEquals("https://as.example.com/ctx/register", json.get("registration_endpoint"));
    }

    @Test
    void disabledEndpointsAreNotPublished() throws IOException {
        Map<String, Object> properties = properties("https://as.example.com");
        properties.put("micronaut.security.endpoints.oauth.enabled", false);
        properties.put("micronaut.security.endpoints.introspection.enabled", false);
        Map<String, Object> json = fetch(properties, AuthorizationServerMetadataConfiguration.PATH);
        assertEquals(Map.of("issuer", "https://as.example.com"), json);
    }

    @Test
    void tokenEndpointIsNotDerivedWithoutRefreshTokenBeans() throws IOException {
        Map<String, Object> properties = properties("https://as.example.com");
        properties.remove("spec.name");
        Map<String, Object> json = fetch(properties, AuthorizationServerMetadataConfiguration.PATH);
        assertFalse(json.containsKey("token_endpoint"));
        assertFalse(json.containsKey("grant_types_supported"));
        assertFalse(json.containsKey("token_endpoint_auth_methods_supported"));
        assertEquals("https://as.example.com/token_info", json.get("introspection_endpoint"));
    }

    @Test
    void configuredValuesOverrideDerivedValues() throws IOException {
        Map<String, Object> properties = properties("https://as.example.com");
        properties.put(PREFIX + ".token-endpoint", "https://tokens.example.com/token");
        properties.put(PREFIX + ".introspection-endpoint", "/introspect");
        Map<String, Object> json = fetch(properties, AuthorizationServerMetadataConfiguration.PATH);
        assertEquals("https://tokens.example.com/token", json.get("token_endpoint"));
        assertFalse(json.containsKey("grant_types_supported"));
        assertFalse(json.containsKey("token_endpoint_auth_methods_supported"));
        assertEquals("https://as.example.com/introspect", json.get("introspection_endpoint"));
    }

    @Test
    void configuredGrantTypesAndAuthMethodsOverrideDerivedOnes() throws IOException {
        Map<String, Object> properties = properties("https://as.example.com");
        properties.put(PREFIX + ".grant-types-supported", "authorization_code,refresh_token");
        properties.put(PREFIX + ".token-endpoint-auth-methods-supported", "client_secret_basic");
        Map<String, Object> json = fetch(properties, AuthorizationServerMetadataConfiguration.PATH);
        assertEquals("https://as.example.com/oauth/access_token", json.get("token_endpoint"));
        assertEquals(List.of("authorization_code", "refresh_token"), json.get("grant_types_supported"));
        assertEquals(List.of("client_secret_basic"), json.get("token_endpoint_auth_methods_supported"));
    }

    private static Map<String, Object> properties(String issuer) {
        Map<String, Object> properties = new HashMap<>();
        properties.put("spec.name", SPEC_NAME);
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".issuer", issuer);
        return properties;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> fetch(Map<String, Object> properties, String path) throws IOException {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            String json = httpClient.toBlocking().retrieve(HttpRequest.GET(path));
            return server.getApplicationContext().getBean(JsonMapper.class).readValue(json, Map.class);
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class RefreshTokenPersistenceStub implements RefreshTokenPersistence {
        @Override
        public void persistToken(RefreshTokenGeneratedEvent event) {
        }

        @Override
        public Publisher<Authentication> getAuthentication(String refreshToken) {
            return Mono.empty();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class RefreshTokenValidatorStub implements RefreshTokenValidator {
        @Override
        public Optional<String> validate(String refreshToken) {
            return Optional.empty();
        }
    }
}
