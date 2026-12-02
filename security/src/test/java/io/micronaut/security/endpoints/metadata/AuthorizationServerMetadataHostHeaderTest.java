package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class AuthorizationServerMetadataHostHeaderTest {

    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;

    @Test
    void forgedHostHeadersDoNotChangeAConfiguredIssuer() throws IOException {
        Map<String, Object> properties = new HashMap<>();
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".issuer", "https://as.example.com");
        properties.put(PREFIX + ".token-endpoint", "/token");
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            Map<?, ?> json = fetchWithForgedHeaders(server, httpClient);
            assertEquals("https://as.example.com", json.get("issuer"));
            assertEquals("https://as.example.com/token", json.get("token_endpoint"));
            assertEquals("https://as.example.com/token_info", json.get("introspection_endpoint"));
        }
    }

    @Test
    void withoutConfiguredIssuerTheIssuerIsDerivedFromTheRequest() throws IOException {
        Map<String, Object> properties = new HashMap<>();
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".token-endpoint", "/token");
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            String json = httpClient.toBlocking().retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH));
            Map<?, ?> body = server.getApplicationContext().getBean(JsonMapper.class).readValue(json, Map.class);
            String origin = "http://localhost:" + server.getPort();
            assertEquals(origin, body.get("issuer"));
            assertEquals(origin + "/token", body.get("token_endpoint"));

            // HttpHostResolver trusts the Forwarded and X-Forwarded-* headers, so the derived issuer follows them.
            Map<?, ?> forged = fetchWithForgedHeaders(server, httpClient);
            assertEquals("https://attacker.example", forged.get("issuer"));
            assertEquals("https://attacker.example/token", forged.get("token_endpoint"));
        }
    }

    private static Map<?, ?> fetchWithForgedHeaders(EmbeddedServer server, HttpClient httpClient) throws IOException {
        String json = httpClient.toBlocking().retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH)
            .header("X-Forwarded-Host", "attacker.example")
            .header("X-Forwarded-Proto", "https"));
        return server.getApplicationContext().getBean(JsonMapper.class).readValue(json, Map.class);
    }
}
