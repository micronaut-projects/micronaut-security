package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthorizationServerMetadataProviderReplacementTest {

    private static final String SPEC_NAME = "AuthorizationServerMetadataProviderReplacementTest";

    @Test
    void replacedProviderServesOneDocumentPerIssuer() throws Exception {
        Map<String, Object> properties = Map.of(
            "spec.name", SPEC_NAME,
            AuthorizationServerMetadataConfiguration.PROPERTY_ENABLED, true
        );
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            JSONAssert.assertEquals("{\"issuer\":\"https://as.example.com/tenant1\",\"token_endpoint\":\"https://as.example.com/tenant1/token\"}",
                client.retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH + "/tenant1")), true);
            JSONAssert.assertEquals("{\"issuer\":\"https://as.example.com/tenant2\",\"token_endpoint\":\"https://as.example.com/tenant2/token\"}",
                client.retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH + "/tenant2")), true);
            for (String path : new String[] {AuthorizationServerMetadataConfiguration.PATH, AuthorizationServerMetadataConfiguration.PATH + "/tenant3",
                AuthorizationServerMetadataConfiguration.PATH + "Xtenant1"}) {
                HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
                    () -> client.exchange(HttpRequest.GET(path)));
                assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
            }
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Replaces(DefaultAuthorizationServerMetadataProvider.class)
    @Singleton
    static class MultiTenantProvider implements AuthorizationServerMetadataProvider<HttpRequest<?>> {
        private static final Map<String, String> TENANTS = Map.of(
            "/tenant1", "https://as.example.com/tenant1",
            "/tenant2", "https://as.example.com/tenant2"
        );

        @Override
        public @Nullable AuthorizationServerMetadata get(@Nullable String path, @NonNull HttpRequest<?> request) {
            // Relies on the documented contract that the path component starts with a slash.
            String issuer = path == null ? null : TENANTS.get("/" + path.substring(1));
            if (issuer == null) {
                return null;
            }
            return AuthorizationServerMetadata.builder()
                .issuer(issuer)
                .tokenEndpoint(issuer + "/token")
                .build();
        }
    }
}
