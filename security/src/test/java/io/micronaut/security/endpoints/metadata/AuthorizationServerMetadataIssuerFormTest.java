package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * RFC 8414 Section 2 requires an https issuer without query or fragment. Micronaut Security does not enforce it: any absolute URI
 * with a host is served and published as configured. Whether to enforce it is an open decision (http stays usable for local development);
 * these cases pin the current behaviour. An issuer with user information is the exception: it is answered with 404
 * (see DefaultAuthorizationServerMetadataProviderTest), because its user information may be a credential.
 */
class AuthorizationServerMetadataIssuerFormTest {

    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;

    @ParameterizedTest
    @ValueSource(strings = {
        "https://as.example.com?x=1",
        "https://as.example.com#f",
        "http://as.example.com",
        "http://localhost:8080",
        "https://AS.Example.com",
    })
    void issuerWithAHostIsPublishedAsConfigured(String issuer) throws IOException {
        Map<String, Object> properties = Map.of(PREFIX + ".enabled", true, PREFIX + ".issuer", issuer);
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            String json = httpClient.toBlocking().retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH));
            Map<?, ?> body = server.getApplicationContext().getBean(JsonMapper.class).readValue(json, Map.class);
            assertEquals(issuer, body.get("issuer"));
        }
    }
}
