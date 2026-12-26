package io.micronaut.security.token.jwt.endpoints;

import com.nimbusds.jose.jwk.JWK;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.BeanProvider;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.endpoints.OauthController;
import io.micronaut.security.endpoints.OauthControllerConfiguration;
import io.micronaut.security.endpoints.introspection.IntrospectionConfiguration;
import io.micronaut.security.endpoints.introspection.IntrospectionController;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadata;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataConfiguration;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataCustomizer;
import io.micronaut.security.endpoints.metadata.DefaultAuthorizationServerMetadataProvider;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwksUriAuthorizationServerMetadataCustomizerTest {

    private static final String SPEC_NAME = "JwksUriAuthorizationServerMetadataCustomizerTest";
    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;

    @Test
    void jwksUriIsTheKeysEndpoint() throws IOException {
        Map<String, Object> json = fetch(properties(), AuthorizationServerMetadataConfiguration.PATH + "/tenant1");
        assertEquals("https://as.example.com/tenant1", json.get("issuer"));
        assertEquals("https://as.example.com/keys", json.get("jwks_uri"));
        assertEquals("https://as.example.com/keys", json.get("seen_jwks_uri"));
    }

    @Test
    void customKeysPathAndContextPathAreHonoured() throws IOException {
        Map<String, Object> properties = properties();
        properties.put("micronaut.security.endpoints.keys.path", "/jwks");
        properties.put("micronaut.server.context-path", "/ctx");
        Map<String, Object> json = fetch(properties, "/ctx" + AuthorizationServerMetadataConfiguration.PATH + "/tenant1");
        assertEquals("https://as.example.com/ctx/jwks", json.get("jwks_uri"));
    }

    @Test
    void configuredJwksUriWins() throws IOException {
        Map<String, Object> properties = properties();
        properties.put(PREFIX + ".jwks-uri", "https://keys.example.com/jwks.json");
        Map<String, Object> json = fetch(properties, AuthorizationServerMetadataConfiguration.PATH + "/tenant1");
        assertEquals("https://keys.example.com/jwks.json", json.get("jwks_uri"));
    }

    @Test
    void jwksUriIsAbsentWithoutKeysEndpoint() throws IOException {
        Map<String, Object> properties = properties();
        properties.remove("spec.name");
        Map<String, Object> json = fetch(properties, AuthorizationServerMetadataConfiguration.PATH + "/tenant1");
        assertFalse(json.containsKey("jwks_uri"));

        properties.put("spec.name", SPEC_NAME);
        properties.put("micronaut.security.endpoints.keys.enabled", false);
        json = fetch(properties, AuthorizationServerMetadataConfiguration.PATH + "/tenant1");
        assertFalse(json.containsKey("jwks_uri"));
    }

    @Test
    void noCustomizerWhenTheMetadataEndpointIsDisabled() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME))) {
            assertTrue(context.containsBean(KeysController.class));
            assertFalse(context.containsBean(JwksUriAuthorizationServerMetadataCustomizer.class));
        }
    }

    @Test
    void builderWithoutIssuerIsLeftUnchanged() {
        JwksUriAuthorizationServerMetadataCustomizer customizer = new JwksUriAuthorizationServerMetadataCustomizer(
            new KeysControllerConfigurationProperties(), () -> "/");
        AuthorizationServerMetadata.Builder builder = AuthorizationServerMetadata.builder();
        customizer.customize(builder, HttpRequest.GET("/"));
        assertNull(builder.getJwksUri());
        assertEquals(Ordered.HIGHEST_PRECEDENCE, customizer.getOrder());
    }

    /**
     * The default provider sorts the customizers itself, so the jwks_uri customizer runs first even when it is injected last.
     */
    @Test
    void jwksUriCustomizerRunsBeforeApplicationCustomizersWhateverTheInjectionOrder() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PREFIX + ".enabled", true, PREFIX + ".issuer", "https://as.example.com"))) {
            AuthorizationServerMetadataConfiguration configuration = context.getBean(AuthorizationServerMetadataConfiguration.class);
            JwksUriAuthorizationServerMetadataCustomizer jwks = new JwksUriAuthorizationServerMetadataCustomizer(
                new KeysControllerConfigurationProperties(), () -> "/");
            List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> customizers = new ArrayList<>(List.of(new DefaultOrderCustomizer(), jwks));
            DefaultAuthorizationServerMetadataProvider provider = new DefaultAuthorizationServerMetadataProvider(configuration,
                request -> "http://localhost", () -> "/",
                JwksUriAuthorizationServerMetadataCustomizerTest.<OauthController>absent(), JwksUriAuthorizationServerMetadataCustomizerTest.<OauthControllerConfiguration>absent(),
                JwksUriAuthorizationServerMetadataCustomizerTest.<IntrospectionController>absent(), JwksUriAuthorizationServerMetadataCustomizerTest.<IntrospectionConfiguration>absent(),
                customizers, null);
            AuthorizationServerMetadata metadata = provider.get(null, HttpRequest.GET("/"));
            assertEquals("https://as.example.com/keys", metadata.getAdditionalClaims().get("seen_jwks_uri"));
        }
    }

    @Test
    void keysPathWithoutLeadingSlashIsNormalisedAndAnInvalidOneIsOmitted() {
        KeysControllerConfigurationProperties keys = new KeysControllerConfigurationProperties();
        keys.setPath("jwks");
        JwksUriAuthorizationServerMetadataCustomizer customizer = new JwksUriAuthorizationServerMetadataCustomizer(keys, () -> "/");
        AuthorizationServerMetadata.Builder builder = AuthorizationServerMetadata.builder().issuer("https://as.example.com/tenant1");
        customizer.customize(builder, HttpRequest.GET("/"));
        assertEquals("https://as.example.com/jwks", builder.getJwksUri());

        keys.setPath("/a b");
        AuthorizationServerMetadata.Builder invalid = AuthorizationServerMetadata.builder().issuer("https://as.example.com");
        customizer.customize(invalid, HttpRequest.GET("/"));
        assertNull(invalid.getJwksUri());
    }

    private static <T> BeanProvider<T> absent() {
        return new BeanProvider<>() {
            @Override
            public T get() {
                throw new IllegalStateException("absent");
            }

            @Override
            public boolean isPresent() {
                return false;
            }
        };
    }

    private static Map<String, Object> properties() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("spec.name", SPEC_NAME);
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".issuer", "https://as.example.com/tenant1");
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

    /**
     * An application customizer with the default order sees the derived jwks_uri.
     */
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class DefaultOrderCustomizer implements AuthorizationServerMetadataCustomizer<HttpRequest<?>> {
        @Override
        public void customize(AuthorizationServerMetadata.Builder builder, HttpRequest<?> request) {
            builder.additionalClaim("seen_jwks_uri", builder.getJwksUri());
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class EmptyJwkProvider implements JwkProvider {
        @Override
        public List<JWK> retrieveJsonWebKeys() {
            return List.of();
        }
    }
}
