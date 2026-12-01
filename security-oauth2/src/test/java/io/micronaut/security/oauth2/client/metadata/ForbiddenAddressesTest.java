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
        "64:ff9b::808:808", "2002:808:808::1"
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
