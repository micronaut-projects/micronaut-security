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
package io.micronaut.security.endpoints.metadata;

import io.micronaut.core.annotation.Internal;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.context.ServerContextPathProvider;
import io.micronaut.http.uri.UriBuilder;
import io.micronaut.security.config.ServerContextPathProviderUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Objects;

/**
 * Builds the absolute URLs published in the OAuth 2.0 Authorization Server Metadata.
 *
 * @since 5.6.0
 */
@Internal
public final class AuthorizationServerMetadataUrls {

    private static final String SLASH = "/";
    private static final String HTTP = "http";
    private static final String HTTPS = "https";
    private static final String SCHEME_SEPARATOR = "://";
    private static final String PLACEHOLDER_ORIGIN = "http://placeholder.invalid";

    private AuthorizationServerMetadataUrls() {
    }

    /**
     * Resolves an endpoint against the issuer. An absolute {@code http} or {@code https} URL with a host and without user information
     * is returned as is.
     * A path starting with a slash is resolved against the origin (scheme, host and port) of the issuer, prefixed with the server context path.
     * Any other value, for example {@code as.example.com/token}, {@code localhost:8080/token}, a network-path reference such as
     * {@code //other.example/token}, a URL with another scheme or with user information, or a value with an illegal character, is invalid.
     *
     * @param issuer The issuer identifier, an absolute URI with a host
     * @param pathOrUrl An absolute URL or a path
     * @param serverContextPathProvider Server context path provider
     * @return An absolute URL, or {@code null} if {@code pathOrUrl} is blank or invalid
     */
    @Nullable
    public static String absoluteUrl(@NonNull String issuer,
                                     @Nullable String pathOrUrl,
                                     @NonNull ServerContextPathProvider serverContextPathProvider) {
        return prepare(pathOrUrl, serverContextPathProvider.getContextPath()).resolve(origin(issuer));
    }

    /**
     * Returns the origin of an issuer: its scheme, {@code ://} and its authority, without parsing it as a URI.
     *
     * @param issuer The issuer identifier, an absolute URI with a host
     * @return The origin, for example {@code https://as.example.com:8443}
     */
    @NonNull
    public static String origin(@NonNull String issuer) {
        int start = issuer.indexOf(SCHEME_SEPARATOR) + SCHEME_SEPARATOR.length();
        int end = issuer.length();
        for (int i = start; i < issuer.length(); i++) {
            char c = issuer.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                end = i;
                break;
            }
        }
        return issuer.substring(0, end);
    }

    /**
     * Returns a route path with a leading slash. Micronaut serves a controller path such as {@code oauth/access_token} at
     * {@code /oauth/access_token}.
     *
     * @param routePath The path of a route of the application
     * @return The path with a leading slash
     */
    @NonNull
    public static String withLeadingSlash(@NonNull String routePath) {
        return routePath.startsWith(SLASH) ? routePath : SLASH + routePath;
    }

    /**
     * Validates a configured value and computes the part which does not depend on the issuer.
     *
     * @param pathOrUrl An absolute URL or a path
     * @param contextPath The server context path
     * @return The prepared value
     */
    @NonNull
    static Prepared prepare(@Nullable String pathOrUrl, @Nullable String contextPath) {
        if (!StringUtils.hasText(pathOrUrl)) {
            return new Prepared(pathOrUrl, contextPath, null, null, false);
        }
        URI uri;
        try {
            uri = new URI(pathOrUrl);
        } catch (URISyntaxException e) {
            return new Prepared(pathOrUrl, contextPath, null, null, true);
        }
        if (uri.isAbsolute()) {
            return isHttpUrlWithoutUserInfo(uri)
                ? new Prepared(pathOrUrl, contextPath, pathOrUrl, null, false)
                : new Prepared(pathOrUrl, contextPath, null, null, true);
        }
        if (!pathOrUrl.startsWith(SLASH) || pathOrUrl.startsWith(SLASH + SLASH)) {
            return new Prepared(pathOrUrl, contextPath, null, null, true);
        }
        String path = ServerContextPathProviderUtils.prependContextPath(pathOrUrl, () -> contextPath);
        String suffix = UriBuilder.of(PLACEHOLDER_ORIGIN).path(path).build().toString().substring(PLACEHOLDER_ORIGIN.length());
        return new Prepared(pathOrUrl, contextPath, null, suffix, false);
    }

    /**
     * Whether a value is an absolute {@code http} or {@code https} URL with a host and without user information.
     *
     * @param url The value
     * @return Whether the value is such a URL
     */
    public static boolean isHttpUrl(@Nullable String url) {
        if (!StringUtils.hasText(url)) {
            return false;
        }
        try {
            URI uri = new URI(url);
            return uri.isAbsolute() && isHttpUrlWithoutUserInfo(uri);
        } catch (URISyntaxException e) {
            return false;
        }
    }

    private static boolean isHttpUrlWithoutUserInfo(@NonNull URI uri) {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        return (HTTP.equals(scheme) || HTTPS.equals(scheme)) && uri.getHost() != null && uri.getRawUserInfo() == null;
    }

    /**
     * A configured value, validated once.
     *
     * @param raw The configured value
     * @param contextPath The server context path the suffix was computed with
     * @param absolute The value, when it is an absolute URL
     * @param suffix The context path and path appended to the origin of the issuer, when the value is a path
     * @param invalid Whether the value is neither blank, an absolute http or https URL with a host and without user information,
     *                nor a path starting with a slash
     */
    record Prepared(@Nullable String raw,
                    @Nullable String contextPath,
                    @Nullable String absolute,
                    @Nullable String suffix,
                    boolean invalid) {

        boolean preparedFor(@Nullable String value, @Nullable String currentContextPath) {
            return Objects.equals(raw, value) && Objects.equals(contextPath, currentContextPath);
        }

        @Nullable
        String resolve(@NonNull String origin) {
            if (absolute != null) {
                return absolute;
            }
            return suffix != null ? origin + suffix : null;
        }
    }
}
