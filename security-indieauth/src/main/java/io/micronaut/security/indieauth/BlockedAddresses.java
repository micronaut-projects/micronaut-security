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

import org.jspecify.annotations.Nullable;

import java.net.Inet4Address;
import java.net.InetAddress;

/**
 * The addresses that requests to user supplied URLs must not reach: loopback, unspecified, private, shared (CGNAT),
 * link-local, unique-local, multicast and reserved ranges, also when an IPv6 address embeds one of the IPv4 ranges,
 * the local-use NAT64 prefix, Teredo, and the Azure WireServer address, which is public but internal to Azure.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
final class BlockedAddresses {

    private BlockedAddresses() {
    }

    /**
     * @param address An IP address
     * @return Whether requests must not reach the address
     */
    static boolean isBlocked(InetAddress address) {
        if (address.isAnyLocalAddress()
            || address.isLoopbackAddress()
            || address.isLinkLocalAddress()
            || address.isSiteLocalAddress()
            || address.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = address.getAddress();
        return address instanceof Inet4Address ? isBlockedIpv4(bytes) : isBlockedIpv6(bytes);
    }

    private static boolean isBlockedIpv4(byte[] bytes) {
        int first = bytes[0] & 0xFF;
        int second = bytes[1] & 0xFF;
        return first == 0 // "this network"
            || first == 10
            || first == 127
            || first == 100 && second >= 64 && second <= 127 // shared address space (CGNAT)
            || first == 169 && second == 254
            || first == 172 && second >= 16 && second <= 31
            || first == 192 && second == 168
            || first == 192 && second == 0 && (bytes[2] & 0xFF) == 0 // IETF protocol assignments
            || first == 198 && (second == 18 || second == 19) // benchmarking
            || first == 168 && second == 63 && (bytes[2] & 0xFF) == 129 && (bytes[3] & 0xFF) == 16 // Azure WireServer
            || first >= 224; // multicast, reserved and broadcast
    }

    private static boolean isBlockedIpv6(byte[] bytes) {
        int first = bytes[0] & 0xFF;
        if ((first & 0xFE) == 0xFC // unique-local fc00::/7
            || first == 0xFE && (bytes[1] & 0xC0) == 0xC0) { // site-local fec0::/10
            return true;
        }
        if (isLocalUseNat64(bytes) // 64:ff9b:1::/48 translates to networks of the operator
            || first == 0x20 && bytes[1] == 0x01 && bytes[2] == 0 && bytes[3] == 0) { // Teredo 2001::/32
            return true;
        }
        if (isZero(bytes, 0, 8) && (bytes[8] & 0xFF) == 0xFF && (bytes[9] & 0xFF) == 0xFF && isZero(bytes, 10, 12)) {
            // IPv4-translated ::ffff:0:0:0/96 embeds an IPv4 address
            return isBlockedIpv4(new byte[] {bytes[12], bytes[13], bytes[14], bytes[15]});
        }
        if (first == 0x20 && bytes[1] == 0x02) { // 6to4 2002::/16 embeds an IPv4 address
            return isBlockedIpv4(new byte[] {bytes[2], bytes[3], bytes[4], bytes[5]});
        }
        if (isZero(bytes, 0, 10) && (isZero(bytes, 10, 12) || (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF)
            || isNat64(bytes)) {
            // IPv4-compatible ::/96, IPv4-mapped ::ffff:0:0/96 and NAT64 64:ff9b::/96 embed an IPv4 address
            return isBlockedIpv4(new byte[] {bytes[12], bytes[13], bytes[14], bytes[15]});
        }
        return false;
    }

    private static boolean isLocalUseNat64(byte[] bytes) {
        return bytes[0] == 0 && bytes[1] == 0x64 && (bytes[2] & 0xFF) == 0xFF && (bytes[3] & 0xFF) == 0x9B
            && bytes[4] == 0 && bytes[5] == 1;
    }

    private static boolean isNat64(byte[] bytes) {
        return bytes[0] == 0 && bytes[1] == 0x64 && (bytes[2] & 0xFF) == 0xFF && (bytes[3] & 0xFF) == 0x9B && isZero(bytes, 4, 12);
    }

    private static boolean isZero(byte[] bytes, int from, int to) {
        for (int i = from; i < to; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param host A host name or an IP literal, IPv6 literals in brackets
     * @return The address of an IP literal, or {@code null} if the host is a name
     */
    static @Nullable InetAddress literal(String host) {
        String candidate = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
        if (!isIpLiteral(candidate)) {
            return null;
        }
        try {
            // never a lookup, unlike InetAddress.getByName
            return InetAddress.ofLiteral(candidate);
        } catch (IllegalArgumentException _) {
            return null;
        }
    }

    private static boolean isIpLiteral(String host) {
        if (host.indexOf(':') >= 0) {
            return true;
        }
        return !host.isEmpty() && host.chars().allMatch(c -> c == '.' || c >= '0' && c <= '9');
    }
}
