package io.micronaut.security.utils;

import io.micronaut.discovery.exceptions.NoAvailableServiceException;
import io.micronaut.http.client.exceptions.HttpClientException;
import io.micronaut.http.client.exceptions.NoHostException;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EndpointUrlFailuresTest {

    private static final NoAvailableServiceException NO_SERVICE = new NoAvailableServiceException("Load balancer contains no servers");
    private static final NoHostException NO_HOST = new NoHostException("URI specifies no host to connect to");

    @Test
    void urlWithoutScheme() {
        assertTrue(EndpointUrlFailures.isCausedByUrl(NO_SERVICE, "idp.example.com/token", () -> false));
        assertTrue(EndpointUrlFailures.isCausedByUrl(NO_HOST, "/token", () -> false));
        assertFalse(EndpointUrlFailures.isCausedByUrl(NO_SERVICE, "idp.example.com/token", () -> true));
        assertFalse(EndpointUrlFailures.isCausedByUrl(new NullPointerException(), "idp.example.com/token", () -> false));
        assertFalse(EndpointUrlFailures.isCausedByUrl(new HttpClientException("Connect Error"), "/token", () -> false));
    }

    @Test
    void urlWithSchemeButNoHost() {
        AtomicBoolean asked = new AtomicBoolean();
        assertTrue(EndpointUrlFailures.isCausedByUrl(new NullPointerException(), "localhost:8080/token", () -> asked.getAndSet(true)));
        assertTrue(EndpointUrlFailures.isCausedByUrl(NO_HOST, "https:///token", () -> asked.getAndSet(true)));
        assertFalse(EndpointUrlFailures.isCausedByUrl(NO_SERVICE, "localhost:8080/token", () -> asked.getAndSet(true)));
        assertFalse(asked.get(), "a named service does not matter for a url with a scheme");
    }

    @Test
    void absoluteUrl() {
        assertFalse(EndpointUrlFailures.isCausedByUrl(NO_HOST, "https://idp.example.com/token", () -> false));
        assertFalse(EndpointUrlFailures.isCausedByUrl(new NullPointerException(), "https://idp.example.com/token", () -> false));
    }
}
