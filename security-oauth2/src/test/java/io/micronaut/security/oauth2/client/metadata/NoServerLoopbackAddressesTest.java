package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Requires;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The HTTP server is on the classpath of the tests, so the bean itself is tested, and its condition read.
 */
class NoServerLoopbackAddressesTest {

    @Test
    void hasNoAddress() {
        assertEquals(Set.of(), new NoServerLoopbackAddresses().addresses());
    }

    @Test
    void isUsedWithoutTheHttpServer() {
        assertArrayEquals(new String[] {"io.micronaut.http.server.HttpServerConfiguration"},
            NoServerLoopbackAddresses.class.getAnnotation(Requires.class).missingClasses());
    }
}
