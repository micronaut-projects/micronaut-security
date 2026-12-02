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

/**
 * Builds the absolute URLs published in the OAuth 2.0 Authorization Server Metadata.
 *
 * @since 5.6.0
 */
@Internal
public final class AuthorizationServerMetadataUrls {

    private static final String SLASH = "/";

    private AuthorizationServerMetadataUrls() {
    }

    /**
     * Resolves an endpoint against the issuer. An absolute URL with a scheme and a host is returned as is.
     * A path starting with a slash is resolved against the origin (scheme, host and port) of the issuer, prefixed with the server context path.
     * Any other value, for example {@code as.example.com/token}, {@code localhost:8080/token}, a network-path reference such as
     * {@code //other.example/token} or a value with an illegal character, is invalid.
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
        if (!StringUtils.hasText(pathOrUrl)) {
            return null;
        }
        URI uri;
        try {
            uri = new URI(pathOrUrl);
        } catch (URISyntaxException e) {
            return null;
        }
        if (uri.isAbsolute()) {
            return uri.getHost() != null ? pathOrUrl : null;
        }
        if (!pathOrUrl.startsWith(SLASH) || pathOrUrl.startsWith(SLASH + SLASH)) {
            return null;
        }
        URI issuerUri = URI.create(issuer);
        String origin = issuerUri.getScheme() + "://" + issuerUri.getRawAuthority();
        return UriBuilder.of(origin)
            .path(ServerContextPathProviderUtils.prependContextPath(pathOrUrl, serverContextPathProvider))
            .build()
            .toString();
    }
}
