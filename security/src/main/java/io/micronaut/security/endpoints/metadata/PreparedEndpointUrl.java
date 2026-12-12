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
import io.micronaut.http.context.ServerContextPathProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.function.Consumer;

/**
 * Resolves one endpoint of the OAuth 2.0 Authorization Server Metadata. The value is validated, and the part which does not depend on
 * the issuer is computed, only when the value or the server context path changes, for example after a configuration refresh.
 * Each request then only prepends the origin of the issuer.
 *
 * @since 5.6.0
 */
@Internal
public final class PreparedEndpointUrl {

    private volatile AuthorizationServerMetadataUrls.Prepared prepared = AuthorizationServerMetadataUrls.prepare(null, null);

    /**
     * Resolves a value against the origin of the issuer.
     *
     * @param value An absolute URL or a path
     * @param origin The origin of the issuer, see {@link AuthorizationServerMetadataUrls#origin(String)}
     * @param serverContextPathProvider Server context path provider
     * @param onInvalid Called with the value when a new value is invalid, once per value
     * @return An absolute URL, or {@code null} if the value is blank or invalid
     */
    @Nullable
    public String resolve(@Nullable String value,
                          @NonNull String origin,
                          @NonNull ServerContextPathProvider serverContextPathProvider,
                          @NonNull Consumer<String> onInvalid) {
        String contextPath = serverContextPathProvider.getContextPath();
        AuthorizationServerMetadataUrls.Prepared current = prepared;
        if (!current.preparedFor(value, contextPath)) {
            // Concurrent requests may prepare the same value twice; both results are equal.
            current = AuthorizationServerMetadataUrls.prepare(value, contextPath);
            prepared = current;
            if (current.invalid()) {
                onInvalid.accept(value);
            }
        }
        return current.resolve(origin);
    }
}
