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

/**
 * Builds the absolute URLs published in the OAuth 2.0 Authorization Server Metadata.
 *
 * @since 5.6.0
 */
@Internal
public final class AuthorizationServerMetadataUrls {

    private AuthorizationServerMetadataUrls() {
    }

    /**
     * Resolves an endpoint against the issuer. An absolute URL is returned as is.
     * A path is resolved against the origin (scheme, host and port) of the issuer, prefixed with the server context path.
     *
     * @param issuer The issuer identifier
     * @param pathOrUrl An absolute URL or a path
     * @param serverContextPathProvider Server context path provider
     * @return An absolute URL, or {@code null} if {@code pathOrUrl} is blank
     */
    @Nullable
    public static String absoluteUrl(@NonNull String issuer,
                                     @Nullable String pathOrUrl,
                                     @NonNull ServerContextPathProvider serverContextPathProvider) {
        if (!StringUtils.hasText(pathOrUrl)) {
            return null;
        }
        if (URI.create(pathOrUrl).isAbsolute()) {
            return pathOrUrl;
        }
        URI issuerUri = URI.create(issuer);
        String origin = issuerUri.getScheme() + "://" + issuerUri.getRawAuthority();
        return UriBuilder.of(origin)
            .path(ServerContextPathProviderUtils.prependContextPath(pathOrUrl, serverContextPathProvider))
            .build()
            .toString();
    }
}
