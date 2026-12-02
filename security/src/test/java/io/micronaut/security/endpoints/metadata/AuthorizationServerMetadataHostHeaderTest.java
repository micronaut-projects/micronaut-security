package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.client.HttpClient;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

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
            // This pins the cost of deriving the issuer (a user decision); see allowedHostsRejectAForgedForwardedHost for the mitigation.
            Map<?, ?> forged = fetchWithForgedHeaders(server, httpClient);
            assertEquals("https://attacker.example", forged.get("issuer"));
            assertEquals("https://attacker.example/token", forged.get("token_endpoint"));
        }
    }

    @Test
    void malformedForwardedHostIsAnsweredWith404() {
        Map<String, Object> properties = Map.of(PREFIX + ".enabled", true);
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
                () -> httpClient.toBlocking().exchange(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH)
                    .header("X-Forwarded-Host", "a b")));
            assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"as.example.com/tenant1", "https://a b", "urn:example:issuer"})
    void invalidConfiguredIssuerIsAnsweredWith404(String issuer) {
        Map<String, Object> properties = Map.of(PREFIX + ".enabled", true, PREFIX + ".issuer", issuer);
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            for (String path : List.of(AuthorizationServerMetadataConfiguration.PATH, AuthorizationServerMetadataConfiguration.PATH + "/tenant1")) {
                for (int i = 0; i < 2; i++) {
                    HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
                        () -> httpClient.toBlocking().exchange(HttpRequest.GET(path)));
                    assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
                }
            }
        }
    }

    /**
     * Documented mitigation when the issuer is not configured: micronaut.server.host-resolution.allowed-hosts makes the host resolver
     * replace a host which does not match with http://localhost, and the endpoint answers 404 for that fallback.
     */
    @Test
    void allowedHostsRejectAForgedForwardedHost() throws IOException {
        Map<String, Object> properties = new HashMap<>();
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".token-endpoint", "/token");
        properties.put("micronaut.server.host-resolution.allowed-hosts", List.of("https://as\\.example\\.com"));
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
                () -> fetchWithForgedHeaders(server, httpClient));
            assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());

            String json = httpClient.toBlocking().retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH)
                .header("X-Forwarded-Host", "as.example.com")
                .header("X-Forwarded-Proto", "https"));
            Map<?, ?> allowed = server.getApplicationContext().getBean(JsonMapper.class).readValue(json, Map.class);
            assertEquals("https://as.example.com", allowed.get("issuer"));
            assertEquals("https://as.example.com/token", allowed.get("token_endpoint"));
        }
    }

    /**
     * The host resolver builds the issuer from the forwarded headers without validating the authority. Only an http or https origin
     * is published; anything else answers 404, including values which a wildcard allowed-hosts pattern would let through.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "as.example.com@evil.example | https | ",
        "evil.example | javascript | ",
        "as.example.com?x=1#frag | https | ",
        "evil.test#.example.com | https | ",
        "evil.test?.example.com | https | ",
        "evil.test/x.example.com | https | /x.example.com",
    })
    void craftedForwardedHostIsAnswered404(String host, String proto, String pathComponent) {
        Map<String, Object> properties = new HashMap<>();
        properties.put(PREFIX + ".enabled", true);
        properties.put("micronaut.server.host-resolution.allowed-hosts", List.of("https?://.*\\.example(\\.com)?"));
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            String path = AuthorizationServerMetadataConfiguration.PATH + (pathComponent == null ? "" : pathComponent);
            HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
                () -> httpClient.toBlocking().exchange(HttpRequest.GET(path)
                    .header("X-Forwarded-Host", host)
                    .header("X-Forwarded-Proto", proto)));
            assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());

            ex = assertThrows(HttpClientResponseException.class,
                () -> httpClient.toBlocking().exchange(HttpRequest.GET(path)
                    .header("Forwarded", "host=\"" + host + "\";proto=" + proto)));
            assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
        }
    }

    private static Map<?, ?> fetchWithForgedHeaders(EmbeddedServer server, HttpClient httpClient) throws IOException {
        String json = httpClient.toBlocking().retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH)
            .header("X-Forwarded-Host", "attacker.example")
            .header("X-Forwarded-Proto", "https"));
        return server.getApplicationContext().getBean(JsonMapper.class).readValue(json, Map.class);
    }
}
