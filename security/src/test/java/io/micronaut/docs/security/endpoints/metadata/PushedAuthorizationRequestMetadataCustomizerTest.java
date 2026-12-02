package io.micronaut.docs.security.endpoints.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

@Property(name = "spec.name", value = "PushedAuthorizationRequestMetadataCustomizerTest")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.issuer", value = "https://as.example.com")
@Property(name = "micronaut.security.endpoints.introspection.enabled", value = StringUtils.FALSE)
@MicronautTest
class PushedAuthorizationRequestMetadataCustomizerTest {

    @Test
    void customizerAddsClaims(@Client("/") HttpClient httpClient) throws Exception {
        String json = httpClient.toBlocking().retrieve(HttpRequest.GET("/.well-known/oauth-authorization-server"));
        JSONAssert.assertEquals("""
            {
              "issuer": "https://as.example.com",
              "pushed_authorization_request_endpoint": "https://as.example.com/par",
              "require_pushed_authorization_requests": true
            }""", json, true);
    }
}
