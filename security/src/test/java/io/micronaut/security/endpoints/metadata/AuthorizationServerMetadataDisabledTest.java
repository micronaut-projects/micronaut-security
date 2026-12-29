package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthorizationServerMetadataDisabledTest {

    @ParameterizedTest
    @ValueSource(strings = {"", "false", "no"})
    void endpointIsDisabledUnlessEnabledIsTrue(String enabled) {
        Map<String, Object> properties = new HashMap<>();
        properties.put("micronaut.security.endpoints.authorization-server-metadata.issuer", "https://as.example.com");
        if (!enabled.isEmpty()) {
            properties.put(AuthorizationServerMetadataConfiguration.PROPERTY_ENABLED, enabled);
        }
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            ApplicationContext context = server.getApplicationContext();
            assertFalse(context.containsBean(AuthorizationServerMetadataConfiguration.class));
            assertFalse(context.containsBean(AuthorizationServerMetadataProvider.class));
            assertFalse(context.containsBean(AuthorizationServerMetadataController.class));

            BlockingHttpClient client = httpClient.toBlocking();
            // Without a route, the security filter answers an anonymous request with 401 (reject-not-found).
            HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
                () -> client.exchange(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH)));
            assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
        }
    }

    @Test
    void withoutRejectNotFoundTheDisabledEndpointAnswers404() {
        Map<String, Object> properties = Map.of(
            "micronaut.security.reject-not-found", false,
            "micronaut.security.endpoints.authorization-server-metadata.issuer", "https://as.example.com"
        );
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
                () -> httpClient.toBlocking().exchange(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH)));
            assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        }
    }
}
