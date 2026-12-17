package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;

class AuthorizationServerMetadataEmptyClaimsTest {

    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;

    @Test
    void absentAndEmptyClaimsAreOmitted() throws Exception {
        Map<String, Object> properties = new HashMap<>();
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".issuer", "https://as.example.com");
        properties.put(PREFIX + ".scopes-supported", "");
        properties.put(PREFIX + ".authorization-endpoint", "   ");
        properties.put(PREFIX + ".service-documentation", "");
        properties.put("micronaut.security.endpoints.introspection.enabled", false);
        String json = fetch(properties);
        JSONAssert.assertEquals("{\"issuer\":\"https://as.example.com\"}", json, true);
        assertFalse(json.contains("[]"));
        assertFalse(json.contains("null"));
        assertFalse(json.contains("\"\""));
    }

    @Test
    void responseTypesSupportedIsOmittedWhenNotConfigured() throws Exception {
        Map<String, Object> properties = new HashMap<>();
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".issuer", "https://as.example.com");
        properties.put(PREFIX + ".scopes-supported", "openid");
        properties.put("micronaut.security.endpoints.introspection.enabled", false);
        String json = fetch(properties);
        JSONAssert.assertEquals("{\"issuer\":\"https://as.example.com\",\"scopes_supported\":[\"openid\"]}", json, true);
        assertFalse(json.contains("response_types_supported"));
    }

    private static String fetch(Map<String, Object> properties) {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            return httpClient.toBlocking().retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH));
        }
    }
}
