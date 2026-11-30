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
package io.micronaut.security.utils;

import io.micronaut.core.annotation.Internal;
import io.micronaut.core.util.StringUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/**
 * Checks the endpoint urls of an identity provider set in configuration, and renders them for error and log messages.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
public final class EndpointUrlUtils {

    /**
     * Maximum number of characters of a configured url shown in a message.
     */
    static final int MAX_LENGTH = 200;

    private static final String REDACTED_USER_INFO = "***";
    private static final String SCHEME_SEPARATOR = "://";

    private EndpointUrlUtils() {
    }

    /**
     * Whether the value is an absolute {@code http} or {@code https} url (scheme compared case-insensitively) with a host.
     * A host which {@link URI#getHost()} does not accept, such as {@code keycloak_1}, counts as a host when the authority
     * has no user information, because the Micronaut HTTP client connects to it.
     *
     * @param value A configured url
     * @return Whether the value is an absolute {@code http} or {@code https} url with a host
     */
    public static boolean isAbsoluteHttpUrl(@Nullable String value) {
        URI uri = parse(value);
        if (uri == null || uri.getScheme() == null || !hasHost(uri)) {
            return false;
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        return scheme.equals("http") || scheme.equals("https");
    }

    private static boolean hasHost(@NonNull URI uri) {
        if (uri.getHost() != null) {
            return true;
        }
        String authority = uri.getRawAuthority();
        return StringUtils.hasText(authority) && authority.indexOf('@') < 0;
    }

    /**
     * A value such as {@code localhost:8080/token} or {@code user:pass@host/token} parses with a scheme
     * ({@code localhost}, {@code user}). The HTTP client then sends the request to the url as is, instead of resolving it
     * against a service.
     *
     * @param value A configured url
     * @return Whether the value parses as a url with a scheme
     */
    public static boolean hasScheme(@Nullable String value) {
        URI uri = parse(value);
        return uri != null && uri.getScheme() != null;
    }

    /**
     * @param value A configured url
     * @return Whether an example made of {@code https://} followed by the value is a useful suggestion: the value is not blank,
     * does not start with {@code /}, has no {@code ://} and no {@code @}.
     */
    public static boolean canPrefixWithHttps(@Nullable String value) {
        return StringUtils.hasText(value)
            && !value.startsWith("/")
            && !value.contains(SCHEME_SEPARATOR)
            && value.indexOf('@') < 0;
    }

    /**
     * Renders a configured url for a message. Credentials embedded in the value (anything before an {@code @} in the
     * authority-like part) are replaced with {@code ***}, control characters such as CR and LF are replaced with {@code _}
     * so that the value cannot forge log lines, and the result is abbreviated to {@value #MAX_LENGTH} characters.
     *
     * @param value A configured url
     * @return The value to show in a message
     */
    @NonNull
    public static String sanitize(@Nullable String value) {
        if (value == null) {
            return "";
        }
        String redacted = redactUserInfo(value);
        StringBuilder sb = new StringBuilder(Math.min(redacted.length(), MAX_LENGTH));
        int length = Math.min(redacted.length(), MAX_LENGTH);
        for (int i = 0; i < length; i++) {
            char c = redacted.charAt(i);
            sb.append(Character.isISOControl(c) ? '_' : c);
        }
        if (redacted.length() > MAX_LENGTH) {
            sb.append("... (").append(redacted.length()).append(" characters)");
        }
        return sb.toString();
    }

    @NonNull
    private static String redactUserInfo(@NonNull String value) {
        int schemeSeparator = value.indexOf(SCHEME_SEPARATOR);
        int authorityStart = schemeSeparator < 0 ? 0 : schemeSeparator + SCHEME_SEPARATOR.length();
        int authorityEnd = value.length();
        for (int i = authorityStart; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                authorityEnd = i;
                break;
            }
        }
        int at = value.lastIndexOf('@', authorityEnd - 1);
        if (at < authorityStart) {
            return value;
        }
        return value.substring(0, authorityStart) + REDACTED_USER_INFO + value.substring(at);
    }

    @Nullable
    private static URI parse(@Nullable String value) {
        if (StringUtils.isEmpty(value)) {
            return null;
        }
        try {
            return new URI(value);
        } catch (URISyntaxException e) {
            return null;
        }
    }
}
