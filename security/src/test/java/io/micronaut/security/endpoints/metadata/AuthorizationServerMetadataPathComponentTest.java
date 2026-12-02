package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * RFC 8414 Section 3.1: the well-known URI suffix is inserted between the host component and the path component of the issuer.
 */
class AuthorizationServerMetadataPathComponentTest {

    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;

    @ParameterizedTest(name = "issuer {0}, request {1} -> {2}")
    @CsvSource({
        "https://as.example.com/tenant1, /.well-known/oauth-authorization-server/tenant1, 200",
        "https://as.example.com/tenant1, /.well-known/oauth-authorization-server/tenant1/, 200",
        "https://as.example.com/tenant1/, /.well-known/oauth-authorization-server/tenant1, 200",
        "https://as.example.com/tenant1, /.well-known/oauth-authorization-server, 404",
        "https://as.example.com/tenant1, /.well-known/oauth-authorization-server/tenant2, 404",
        "https://as.example.com/tenant1, /.well-known/oauth-authorization-server/tenant1/extra, 404",
        "https://as.example.com/a/b, /.well-known/oauth-authorization-server/a/b, 200",
        "https://as.example.com/a/b, /.well-known/oauth-authorization-server/a, 404",
        "https://as.example.com, /.well-known/oauth-authorization-server, 200",
        // An issuer without a path component is served only at the well-known path itself.
        "https://as.example.com, /.well-known/oauth-authorization-server/, 404",
        "https://as.example.com/, /.well-known/oauth-authorization-server/, 404",
        "https://as.example.com, /.well-known/oauth-authorization-server/tenant1, 404",
        "https://as.example.com/, /.well-known/oauth-authorization-server, 200",
        "https://as.example.com/ten%20ant, /.well-known/oauth-authorization-server/ten%20ant, 200",
        "https://as.example.com, /.well-known/oauth-authorization-serverXYZ, 404",
        "https://as.example.com/tenant1, /.well-known/oauth-authorization-server//tenant1, 404",
        // The path variable is decoded, so an encoded slash matches; the document still names the configured issuer.
        "https://as.example.com/a/b, /.well-known/oauth-authorization-server/a%2Fb, 200",
        "https://as.example.com/Tenant1, /.well-known/oauth-authorization-server/tenant1, 404",
    })
    void pathComponentMustMatchTheIssuer(String issuer, String path, int status) throws IOException {
        Map<String, Object> properties = Map.of(
            PREFIX + ".enabled", true,
            PREFIX + ".issuer", issuer,
            PREFIX + ".token-endpoint", "/token"
        );
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            if (status == 200) {
                String json = client.retrieve(HttpRequest.GET(path));
                Map<?, ?> body = server.getApplicationContext().getBean(JsonMapper.class).readValue(json, Map.class);
                assertEquals(issuer, body.get("issuer"));
                assertEquals("https://as.example.com/token", body.get("token_endpoint"));
            } else {
                HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
                    () -> client.exchange(HttpRequest.GET(path)));
                assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
            }
        }
    }
}
