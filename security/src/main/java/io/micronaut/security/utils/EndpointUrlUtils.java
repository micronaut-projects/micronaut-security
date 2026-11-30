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
import java.util.regex.Pattern;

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
    private static final Pattern SCHEME = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*");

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
        return scheme(value) != null;
    }

    /**
     * Advice to fix a url which is not an absolute {@code http} or {@code https} url, as a sentence without its final period.
     * <ul>
     *     <li>Without a scheme, such as {@code idp.example.com/token}: set a url which starts with {@code https://}.</li>
     *     <li>With an {@code http} or {@code https} scheme but no host, such as {@code https:///token}: put the host after the scheme.</li>
     *     <li>With another scheme and {@code ://}, such as {@code htps://idp.example.com}: the scheme is not http or https.</li>
     *     <li>With another scheme and no {@code ://}, such as {@code localhost:8080/token}: the part before {@code :} is read as
     *     the scheme, not as a host name.</li>
     * </ul>
     * Where it helps, the advice ends with an example made of {@code https://} followed by the value. A scheme is shown only
     * when it is shown in {@link #sanitize(String)} too, so that redacted credentials are not echoed.
     *
     * @param value A configured url which is not an absolute {@code http} or {@code https} url
     * @return The advice
     */
    @NonNull
    public static String advice(@Nullable String value) {
        String scheme = scheme(value);
        String setUrl = "Set a URL which starts with https:// (or http://)";
        if (scheme == null) {
            return setUrl + example(value);
        }
        String lowerCaseScheme = scheme.toLowerCase(Locale.ROOT);
        if (lowerCaseScheme.equals("http") || lowerCaseScheme.equals("https")) {
            return "Put the host name after " + lowerCaseScheme + SCHEME_SEPARATOR;
        }
        boolean schemeShown = sanitize(value).startsWith(scheme + ":");
        if (value.contains(SCHEME_SEPARATOR)) {
            return (schemeShown ? "The scheme [" + scheme + "] is not http or https. " : "The scheme is not http or https. ") + setUrl;
        }
        return (schemeShown
            ? "It is read as a URL with the scheme [" + scheme + "], not as a host name. "
            : "It is read as a URL with a scheme other than http or https. ") + setUrl + example(value);
    }

    /**
     * @param value A configured url
     * @return The scheme the value parses with, or {@code null} if it has none or cannot be parsed
     */
    @Nullable
    public static String scheme(@Nullable String value) {
        URI uri = parse(value);
        return uri == null ? null : uri.getScheme();
    }

    @NonNull
    private static String example(@Nullable String value) {
        return canPrefixWithHttps(value) ? ", for example [https://" + sanitize(value) + "]" : "";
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
        return printable(redactUserInfo(value));
    }

    /**
     * Renders a name, such as a client or provider name, for a message: control characters such as CR and LF are replaced
     * with {@code _} and the result is abbreviated to {@value #MAX_LENGTH} characters. Unlike {@link #sanitize(String)},
     * nothing is redacted.
     *
     * @param value A name
     * @return The value to show in a message
     */
    @NonNull
    public static String printable(@Nullable String value) {
        if (value == null) {
            return "";
        }
        int length = Math.min(value.length(), MAX_LENGTH);
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            char c = value.charAt(i);
            sb.append(Character.isISOControl(c) ? '_' : c);
        }
        if (value.length() > MAX_LENGTH) {
            sb.append("... (").append(value.length()).append(" characters)");
        }
        return sb.toString();
    }

    @NonNull
    private static String redactUserInfo(@NonNull String value) {
        // the authority follows "<scheme>://" only when what precedes the first "://" is a scheme
        int schemeSeparator = value.indexOf(SCHEME_SEPARATOR);
        boolean schemePrefix = schemeSeparator > 0 && SCHEME.matcher(value.substring(0, schemeSeparator)).matches();
        int authorityStart = schemePrefix ? schemeSeparator + SCHEME_SEPARATOR.length() : 0;
        // with a "://" which does not follow a scheme, such as 1http://user:password@host, a '/' does not end the
        // credentials: redact up to the last '@' before the query or the fragment
        boolean slashEndsAuthority = schemePrefix || schemeSeparator < 0;
        int authorityEnd = value.length();
        for (int i = authorityStart; i < value.length(); i++) {
            char c = value.charAt(i);
            if ((c == '/' && slashEndsAuthority) || c == '?' || c == '#') {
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
