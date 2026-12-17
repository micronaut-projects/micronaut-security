package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.util.HashMap;
import java.util.Map;

class AuthorizationServerMetadataInvalidEndpointValuesTest {

    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;

    @Test
    void invalidEndpointValuesAreOmittedOnEveryRequest() throws Exception {
        Map<String, Object> properties = new HashMap<>();
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".issuer", "https://as.example.com");
        properties.put(PREFIX + ".authorization-endpoint", "as.example.com/authorize");
        properties.put(PREFIX + ".token-endpoint", "localhost:8080/oauth/access_token");
        properties.put(PREFIX + ".registration-endpoint", "https://as.example.com/{tenant}/register");
        properties.put(PREFIX + ".revocation-endpoint", "/revoke");
        properties.put("micronaut.security.endpoints.introspection.enabled", false);
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            for (int i = 0; i < 2; i++) {
                String json = client.retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH));
                JSONAssert.assertEquals("{\"issuer\":\"https://as.example.com\",\"revocation_endpoint\":\"https://as.example.com/revoke\"}",
                    json, true);
            }
        }
    }
}
