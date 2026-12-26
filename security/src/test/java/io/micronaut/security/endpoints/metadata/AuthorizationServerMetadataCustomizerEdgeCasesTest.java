package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthorizationServerMetadataCustomizerEdgeCasesTest {

    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;
    private static final String THROWING = "AuthorizationServerMetadataCustomizerEdgeCasesTestThrowing";
    private static final String ISSUER_CHANGING = "AuthorizationServerMetadataCustomizerEdgeCasesTestIssuerChanging";

    @Test
    void failingCustomizerAnswers500WithoutAPartialDocument() {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties(THROWING));
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
                () -> httpClient.toBlocking().exchange(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH), String.class));
            assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, ex.getStatus());
            String body = ex.getResponse().getBody(String.class).orElse("");
            assertFalse(body.contains("https://as.example.com"), body);
        }
    }

    /**
     * Customizers receive the builder after the path component was matched against the issuer, and the builder lets them change the issuer.
     * The served document then names an issuer which differs from the one in the well-known URL (RFC 8414 Section 3.3), which the guide warns
     * against. Whether to prevent it is an open decision; this test pins the current behaviour.
     */
    @Test
    void customizerCanChangeTheIssuer() throws Exception {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties(ISSUER_CHANGING));
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            String json = httpClient.toBlocking().retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH));
            JSONAssert.assertEquals("{\"issuer\":\"https://other.example.com\"}", json, true);
        }
    }

    private static Map<String, Object> properties(String specName) {
        return Map.of(
            "spec.name", specName,
            PREFIX + ".enabled", true,
            PREFIX + ".issuer", "https://as.example.com",
            "micronaut.security.endpoints.introspection.enabled", false
        );
    }

    @Requires(property = "spec.name", value = THROWING)
    @Singleton
    static class ThrowingCustomizer implements AuthorizationServerMetadataCustomizer<HttpRequest<?>> {
        @Override
        public void customize(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull HttpRequest<?> request) {
            throw new IllegalStateException("customizer failure");
        }
    }

    @Requires(property = "spec.name", value = ISSUER_CHANGING)
    @Singleton
    static class IssuerChangingCustomizer implements AuthorizationServerMetadataCustomizer<HttpRequest<?>> {
        @Override
        public void customize(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull HttpRequest<?> request) {
            builder.issuer("https://other.example.com");
        }
    }
}
