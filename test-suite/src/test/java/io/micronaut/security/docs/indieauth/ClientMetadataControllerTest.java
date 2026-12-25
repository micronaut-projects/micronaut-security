package io.micronaut.security.docs.indieauth;

import io.micronaut.context.annotation.Property;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

@Property(name = "spec.name", value = "ClientMetadataControllerTest")
@Property(name = "micronaut.security.authentication", value = "cookie")
@Property(name = "micronaut.security.token.jwt.signatures.secret.generator.secret", value = "test-fixture-not-a-secret-test-fixture-not-a-secret")
@Property(name = "micronaut.security.indieauth.client-id", value = "https://app.example/indieauth/client")
@MicronautTest
class ClientMetadataControllerTest {

    private static final Argument<Map<String, Object>> JSON_OBJECT = Argument.mapOf(String.class, Object.class);

    @Test
    void clientMetadata(@Client("/") HttpClient httpClient) {
        BlockingHttpClient client = httpClient.toBlocking();
        Map<String, Object> metadata = client.retrieve(HttpRequest.GET("/indieauth/client"), JSON_OBJECT);
        assertEquals(Map.of(
            "client_id", "https://app.example/indieauth/client",
            "client_name", "Example App",
            "client_uri", "https://app.example/",
            "redirect_uris", List.of("https://app.example/oauth/callback/indieauth")), metadata);
    }

    @Test
    void redirectUrisIgnoreTheHostOfTheRequest(@Client("/") HttpClient httpClient) {
        BlockingHttpClient client = httpClient.toBlocking();
        Map<String, Object> metadata = client.retrieve(HttpRequest.GET("/indieauth/client")
            .header("Host", "attacker.example")
            .header("X-Forwarded-Host", "attacker.example"), JSON_OBJECT);
        assertEquals(List.of("https://app.example/oauth/callback/indieauth"), metadata.get("redirect_uris"));
    }
}
