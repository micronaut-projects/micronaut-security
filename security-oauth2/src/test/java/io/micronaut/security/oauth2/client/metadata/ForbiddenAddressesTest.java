package io.micronaut.security.oauth2.client.metadata;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.UnknownHostException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ForbiddenAddressesTest {

    @ParameterizedTest
    @ValueSource(strings = {
        "0.0.0.0", "0.255.255.255", "10.0.0.0", "10.255.255.255", "100.64.0.0", "100.127.255.255",
        "127.0.0.0", "127.0.0.1", "127.255.255.255", "168.63.129.16", "169.254.0.0", "169.254.169.254", "169.254.255.255",
        "172.16.0.0", "172.31.255.255", "192.0.0.0", "192.0.0.255", "192.168.0.0", "192.168.255.255",
        "198.18.0.0", "198.19.255.255", "224.0.0.0", "239.255.255.255", "240.0.0.0", "255.255.255.254", "255.255.255.255",
        "::", "::1", "::2", "fc00::", "fcff::1", "fd00::1", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "fe80::", "fe80::1", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fec0::1", "feff::1", "ff00::", "ff02::1", "ffff::",
        "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "4000::", "5f00::1", "100::1",
        "2001::1", "2001:0:7f00:1::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
        "::127.0.0.1", "::10.0.0.1", "::8.8.8.8", "::ffff:0:7f00:1",
        "64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::808:808", "64:ff9b:0:0:1::808:808", "64:ff9c::808:808",
        "192.0.2.0", "192.0.2.255", "192.88.99.0", "192.88.99.255", "198.51.100.0", "198.51.100.255", "203.0.113.0", "203.0.113.255",
        "192.0.0.9", "192.0.0.10", "192.0.0.170",
        "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2002::", "2002:808:808::1", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2001:1::1", "2001:2::", "2001:3::", "2001:4:112::", "2001:10::", "2001:20::", "2001:30::", "100:0:0:1::", "100::",
        "64:ff9b::c000:201", "64:ff9b::c633:6401", "64:ff9b::cb00:7101", "64:ff9b::c058:6301",
        "2002:7f00:1::", "2002:a00:1::1", "2002:c0a8:101::", "2002:a9fe:a9fe::"
    })
    void forbidsAddressesWhichAreNotPublic(String address) {
        assertTrue(ForbiddenAddresses.isForbidden(InetAddress.ofLiteral(address), false));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "1.0.0.0", "8.8.8.8", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.0",
        "168.63.129.15", "168.63.129.17", "168.63.128.16", "168.62.129.16", "169.253.255.255", "169.255.0.0",
        "172.15.255.255", "172.32.0.0", "191.255.255.255", "192.0.1.0", "192.1.0.0", "192.167.255.255", "192.169.0.0",
        "198.17.255.255", "198.20.0.0", "223.255.255.255",
        "2000::", "2001:200::", "2001:4860:4860::8888", "2003::1", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "192.0.1.255", "192.0.3.0", "192.88.98.255", "192.88.100.0", "192.87.99.0", "198.51.99.255", "198.51.101.0", "198.50.100.0",
        "203.0.112.255", "203.0.114.0", "203.1.113.0", "202.0.113.0",
        "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::",
        // globally reachable, and not in RFC 6890
        "192.31.196.1", "192.52.193.1", "192.175.48.1", "2620:4f:8000::1",
        "64:ff9b::808:808"
    })
    void allowsPublicAddresses(String address) {
        assertFalse(ForbiddenAddresses.isForbidden(InetAddress.ofLiteral(address), false));
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1"})
    void forbidsIpv4MappedAddresses(String address) throws UnknownHostException {
        assertTrue(ForbiddenAddresses.isForbidden(InetAddress.getByName("::ffff:" + address), false));
        byte[] bytes = new byte[16];
        bytes[10] = (byte) 0xFF;
        bytes[11] = (byte) 0xFF;
        System.arraycopy(InetAddress.ofLiteral(address).getAddress(), 0, bytes, 12, 4);
        assertTrue(ForbiddenAddresses.isForbidden(InetAddress.getByAddress(bytes), false));
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "127.255.255.255", "::1"})
    void allowsLoopbackWithTheOptOut(String address) {
        assertFalse(ForbiddenAddresses.isForbidden(InetAddress.ofLiteral(address), true));
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.0.0.0", "10.0.0.1", "169.254.169.254", "192.168.0.1", "100.64.0.1", "::", "fd00::1", "fe80::1", "64:ff9b::a00:1", "::10.0.0.1"})
    void theLoopbackOptOutAllowsNoOtherAddress(String address) {
        assertTrue(ForbiddenAddresses.isForbidden(InetAddress.ofLiteral(address), true));
    }
}
