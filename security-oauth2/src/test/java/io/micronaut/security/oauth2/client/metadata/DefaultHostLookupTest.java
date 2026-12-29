package io.micronaut.security.oauth2.client.metadata;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Only IP literals and localhost, which need no name server.
 */
class DefaultHostLookupTest {

    private final DefaultHostLookup lookup = new DefaultHostLookup();

    @Test
    void returnsTheAddressesOfAnIpLiteral() throws UnknownHostException {
        assertEquals(List.of(InetAddress.ofLiteral("8.8.8.8")), lookup.lookup("8.8.8.8"));
        assertEquals(List.of(InetAddress.ofLiteral("2001:4860:4860::8888")), lookup.lookup("[2001:4860:4860::8888]"));
    }

    @Test
    void returnsEveryAddressOfAHost() throws UnknownHostException {
        List<InetAddress> addresses = lookup.lookup("localhost");
        assertTrue(addresses.stream().allMatch(InetAddress::isLoopbackAddress), addresses.toString());
        assertEquals(List.of(InetAddress.getAllByName("localhost")), addresses);
    }

    @Test
    void returnsAnImmutableList() throws UnknownHostException {
        List<InetAddress> addresses = lookup.lookup("8.8.8.8");
        assertThrows(UnsupportedOperationException.class, () -> addresses.add(InetAddress.ofLiteral("1.1.1.1")));
    }

    @Test
    void failsForAnInvalidLiteral() {
        assertThrows(UnknownHostException.class, () -> lookup.lookup("[::1"));
    }
}
