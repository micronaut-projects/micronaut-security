/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.security.indieauth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.UnknownHostException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BlockedAddressesTest {

    @ParameterizedTest
    @ValueSource(strings = {"0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.1", "100.127.255.254", "127.0.0.1", "127.1",
        "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.168.1.1", "192.0.0.8", "198.18.0.1", "198.19.255.255",
        "224.0.0.1", "240.0.0.1", "255.255.255.255", "2130706433",
        "::", "::1", "fe80::1", "fec0::1", "fc00::1", "fd12:3456::1", "ff02::1",
        "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::127.0.0.1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::1", "2002:c0a8:101::1",
        "168.63.129.16", "64:ff9b:1::a00:1", "64:ff9b:1::5db8:d822", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::ffff:0:a00:1", "::ffff:0:7f00:1"})
    void blocked(String address) throws UnknownHostException {
        assertTrue(BlockedAddresses.isBlocked(InetAddress.getByName(address)), address);
    }

    @ParameterizedTest
    @ValueSource(strings = {"93.184.216.34", "100.63.255.255", "100.128.0.1", "172.15.255.255", "172.32.0.1",
        "192.0.1.1", "192.169.0.1", "198.17.0.1", "198.20.0.1", "223.255.255.255", "1.1.1.1",
        "2606:4700:4700::1111", "::ffff:93.184.216.34", "64:ff9b::5db8:d822", "2002:5db8:d822::1", "64:ff9b:2::a9fe:a9fe",
        "fe00::1", "::5db8:d822", "168.63.129.17", "168.63.130.16", "::ffff:0:5db8:d822", "2001:db9::1", "2001:1::1"})
    void allowed(String address) throws UnknownHostException {
        assertFalse(BlockedAddresses.isBlocked(InetAddress.getByName(address)), address);
    }

    @Test
    void literal() {
        assertNotNull(BlockedAddresses.literal("[::1]"));
        assertNotNull(BlockedAddresses.literal("127.0.0.1"));
        assertNotNull(BlockedAddresses.literal("2130706433"));
        assertNull(BlockedAddresses.literal("example.com"));
        assertNull(BlockedAddresses.literal(""));
        assertNull(BlockedAddresses.literal("1.2.3.4.5"));
        assertNull(BlockedAddresses.literal("[zz::1]"));
    }
}
