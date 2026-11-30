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

import io.micronaut.core.util.StringUtils;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Set;

/**
 * Validates and canonicalizes the URLs of
 * <a href="https://indieauth.spec.indieweb.org/#user-profile-url">sections 3.2 to 3.4</a> of IndieAuth.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
final class IndieAuthUrls {

    /**
     * The maximum length of a profile URL.
     */
    static final int MAX_LENGTH = 2048;

    private static final String HTTPS = "https";
    private static final String HTTP = "http";
    private static final String SCHEME_SEPARATOR = "://";
    private static final Set<String> DOT_SEGMENTS = Set.of(".", "..", "%2e", "%2e%2e", ".%2e", "%2e.");
    private static final Set<String> LOOPBACK_LITERALS = Set.of("127.0.0.1", "[::1]");

    private IndieAuthUrls() {
    }

    /**
     * Canonicalizes a profile URL entered by a user or returned by an authorization server. A value without a scheme,
     * such as {@code example.com}, gets the {@code https} scheme, and a missing path becomes {@code /}. Values longer
     * than {@value #MAX_LENGTH} characters are refused.
     *
     * @param input The URL
     * @param allowHttp Whether the {@code http} scheme is accepted
     * @param allowPort Whether a port is accepted
     * @return The canonical profile URL, or {@code null} if the input is not a valid profile URL
     */
    static @Nullable URI canonicalProfileUrl(@Nullable String input, boolean allowHttp, boolean allowPort) {
        if (StringUtils.isEmpty(input)) {
            return null;
        }
        String value = input.strip();
        if (value.length() > MAX_LENGTH) {
            // the request cookie carries the URL, and browsers drop cookies over about 4 KB
            return null;
        }
        URI uri = parse(value.contains(SCHEME_SEPARATOR) ? value : HTTPS + SCHEME_SEPARATOR + value);
        if (uri == null || !hasValidStructure(uri, allowHttp)) {
            return null;
        }
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (BlockedAddresses.literal(host) != null || uri.getPort() != -1 && !allowPort) {
            return null;
        }
        StringBuilder canonical = new StringBuilder(uri.getScheme().toLowerCase(Locale.ROOT))
            .append(SCHEME_SEPARATOR)
            .append(host);
        if (uri.getPort() != -1) {
            canonical.append(':').append(uri.getPort());
        }
        canonical.append(StringUtils.isEmpty(uri.getRawPath()) ? "/" : uri.getRawPath());
        if (uri.getRawQuery() != null) {
            canonical.append('?').append(uri.getRawQuery());
        }
        return parse(canonical.toString());
    }

    /**
     * Validates a client identifier according to section 3.3 of IndieAuth. A missing path becomes {@code /}, as
     * section 3.4 says.
     *
     * @param clientId The client identifier
     * @return The client identifier, with the path {@code /} if it had none, or {@code null} if it is not valid
     */
    static @Nullable String canonicalClientId(@Nullable String clientId) {
        URI uri = StringUtils.isEmpty(clientId) ? null : parse(clientId);
        if (uri == null || !hasValidStructure(uri, true)) {
            return null;
        }
        String host = uri.getHost();
        if (BlockedAddresses.literal(host) != null && !LOOPBACK_LITERALS.contains(host)) {
            return null;
        }
        if (StringUtils.isEmpty(uri.getRawPath())) {
            // a query without a path: https://app.example?x becomes https://app.example/?x
            int query = clientId.indexOf('?');
            return query < 0 ? clientId + "/" : clientId.substring(0, query) + "/" + clientId.substring(query);
        }
        return clientId;
    }

    private static boolean hasValidStructure(URI uri, boolean allowHttp) {
        if (!uri.isAbsolute() || uri.isOpaque() || uri.getHost() == null
            || uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
            return false;
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if (!HTTPS.equals(scheme) && !(allowHttp && HTTP.equals(scheme))) {
            return false;
        }
        String path = uri.getRawPath();
        if (path != null) {
            for (String segment : path.split("/", -1)) {
                if (DOT_SEGMENTS.contains(segment.toLowerCase(Locale.ROOT))) {
                    return false;
                }
            }
        }
        return true;
    }

    private static @Nullable URI parse(String value) {
        try {
            return new URI(value);
        } catch (URISyntaxException e) {
            return null;
        }
    }
}
