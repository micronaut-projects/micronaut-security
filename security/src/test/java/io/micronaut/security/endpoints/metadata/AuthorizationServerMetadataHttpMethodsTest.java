package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * With {@code reject-not-found} disabled, the status codes come from the router instead of the security filter.
 */
class AuthorizationServerMetadataHttpMethodsTest {

    private static EmbeddedServer server;
    private static HttpClient httpClient;

    @BeforeAll
    static void start() {
        server = ApplicationContext.run(EmbeddedServer.class, Map.of(
            "micronaut.security.reject-not-found", false,
            AuthorizationServerMetadataConfiguration.PROPERTY_ENABLED, true,
            AuthorizationServerMetadataConfiguration.PREFIX + ".issuer", "https://as.example.com"
        ));
        httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL());
    }

    @AfterAll
    static void stop() {
        httpClient.close();
        server.close();
    }

    @Test
    void postIsNotAllowed() {
        HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
            () -> httpClient.toBlocking().exchange(HttpRequest.POST(AuthorizationServerMetadataConfiguration.PATH, "{}")));
        assertEquals(HttpStatus.METHOD_NOT_ALLOWED, ex.getStatus());
    }

    @Test
    void headIsServed() {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpResponse<?> response = client.exchange(HttpRequest.HEAD(AuthorizationServerMetadataConfiguration.PATH));
        assertEquals(HttpStatus.OK, response.getStatus());
    }

    @Test
    void optionsIsNotAllowed() {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(HttpRequest.OPTIONS(AuthorizationServerMetadataConfiguration.PATH)));
        assertEquals(HttpStatus.METHOD_NOT_ALLOWED, ex.getStatus());
    }

    @Test
    void xmlIsNotAcceptable() {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpClientResponseException ex = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH).accept(MediaType.APPLICATION_XML_TYPE)));
        assertEquals(HttpStatus.NOT_ACCEPTABLE, ex.getStatus());
    }
}
