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
package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.core.annotation.Internal;

import java.net.Inet4Address;
import java.net.InetAddress;

/**
 * The addresses a client metadata document is never fetched from, because they are not public: the special-use addresses of
 * RFC 6890, the entries of the IANA special-purpose registries which are not globally reachable, and a public address
 * which is internal to Azure.
 *
 * <p>IPv4 addresses are public unless they belong to a listed range. IPv6 addresses are forbidden unless they are global
 * unicast (2000::/3), so loopback, unspecified, unique local, link-local, site-local, multicast, discard-only,
 * IPv4-compatible and local-use NAT64 addresses are all forbidden. The JDK represents IPv4-mapped addresses as
 * {@link Inet4Address}.</p>
 *
 * <p>NAT64 addresses (64:ff9b::/96) deviate from RFC 6890, which lists them: they are forbidden only if the IPv4 address they
 * embed is. Otherwise no IPv4-only host could be reached from an IPv6-only network with DNS64.</p>
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.7">OAuth Client ID Metadata Document, Section 10.7. Server Side Request Forgery (SSRF) Attacks</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6890#section-2.2">RFC 6890, Section 2.2. Information Requirements</a>
 * @since 5.6.0
 */
@Internal
final class ForbiddenAddresses {

    private ForbiddenAddresses() {
    }

    /**
     * @param address An address
     * @param allowLoopback Whether loopback addresses are allowed
     * @return Whether a client metadata document must not be fetched from the address
     */
    static boolean isForbidden(InetAddress address, boolean allowLoopback) {
        if (allowLoopback && address.isLoopbackAddress()) {
            return false;
        }
        byte[] bytes = address.getAddress();
        return address instanceof Inet4Address ? isForbiddenIpv4(bytes, 0) : isForbiddenIpv6(bytes);
    }

    private static boolean isForbiddenIpv4(byte[] bytes, int offset) {
        int first = unsigned(bytes, offset);
        int second = unsigned(bytes, offset + 1);
        int third = unsigned(bytes, offset + 2);
        int fourth = unsigned(bytes, offset + 3);
        return switch (first) {
            case 0, 10, 127 -> true; // this network, private, loopback
            case 100 -> second >= 64 && second <= 127; // shared address space
            case 168 -> second == 63 && third == 129 && fourth == 16; // a public address, internal to Azure
            case 169 -> second == 254; // link-local
            case 172 -> second >= 16 && second <= 31; // private
            case 192 -> second == 168 // private
                || second == 0 && (third == 0 || third == 2) // IETF protocol assignments, documentation
                || second == 88 && third == 99; // 6to4 relay anycast
            case 198 -> second == 18 || second == 19 // benchmarking
                || second == 51 && third == 100; // documentation
            case 203 -> second == 0 && third == 113; // documentation
            default -> first >= 224; // multicast, reserved, broadcast
        };
    }

    private static boolean isForbiddenIpv6(byte[] bytes) {
        int first = group(bytes, 0);
        int second = group(bytes, 1);
        if (first == 0x64 && second == 0xFF9B && isZero(bytes, 2, 6)) { // NAT64
            return isForbiddenIpv4(bytes, 12);
        }
        return (first & 0xE000) != 0x2000 // not global unicast
            || first == 0x2001 && (second < 0x200 || second == 0xDB8) // IETF protocol assignments, documentation
            || first == 0x2002 // 6to4
            || first == 0x3FFF && second < 0x1000; // documentation
    }

    private static boolean isZero(byte[] bytes, int fromGroup, int toGroup) {
        for (int i = fromGroup; i < toGroup; i++) {
            if (group(bytes, i) != 0) {
                return false;
            }
        }
        return true;
    }

    private static int group(byte[] bytes, int index) {
        return unsigned(bytes, index * 2) << 8 | unsigned(bytes, index * 2 + 1);
    }

    private static int unsigned(byte[] bytes, int index) {
        return bytes[index] & 0xFF;
    }
}
