package io.micronaut.docs.security.endpoints.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Property(name = "spec.name", value = "TenantAuthorizationServerMetadataProviderTest")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.enabled", value = StringUtils.TRUE)
@MicronautTest
class TenantAuthorizationServerMetadataProviderTest {

    @Test
    void eachTenantKeepsTheDerivedValues(@Client("/") HttpClient httpClient) throws Exception {
        BlockingHttpClient client = httpClient.toBlocking();
        JSONAssert.assertEquals("""
            {
              "issuer": "https://as.example.com/tenant1",
              "introspection_endpoint": "https://as.example.com/token_info"
            }""", client.retrieve(HttpRequest.GET("/.well-known/oauth-authorization-server/tenant1")), true);
        JSONAssert.assertEquals("""
            {
              "issuer": "https://as.example.com",
              "introspection_endpoint": "https://as.example.com/token_info"
            }""", client.retrieve(HttpRequest.GET("/.well-known/oauth-authorization-server")), true);
        HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(HttpRequest.GET("/.well-known/oauth-authorization-server/tenant3")));
        assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
    }
}
