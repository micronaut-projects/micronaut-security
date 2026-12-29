package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Requires;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The Netty HTTP server is on the classpath of the tests, so the bean itself is tested, and its condition read. The probe
 * of the classpath without it is described in the pull request.
 */
class DefaultServerLoopbackAddressesTest {

    @Test
    void establishesNoAddress() {
        assertEquals(Set.of(), new DefaultServerLoopbackAddresses().addresses());
    }

    @Test
    void isUsedWithoutTheNettyHttpServer() {
        assertArrayEquals(new String[] {"io.micronaut.http.server.netty.NettyServerCustomizer"},
            DefaultServerLoopbackAddresses.class.getAnnotation(Requires.class).missingClasses());
    }
}
