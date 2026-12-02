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

import io.micronaut.core.annotation.Experimental;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Provides the OAuth 2.0 Authorization Server Metadata served at {@value AuthorizationServerMetadataConfiguration#PATH}.
 * Replace the default implementation to serve, for example, a different document per issuer.
 * <p>
 * The provider is called for every request to the endpoint, on the server's event loop. It must not block; cache expensive values.
 * <p>
 * Unlike the Protected Resource Metadata provider of micronaut-security-oauth2, there is a single method, which may return {@code null}:
 * the path component selects the issuer, and an unknown issuer must be answered with 404.
 *
 * @param <T> The request type
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8414#section-3">RFC 8414 Section 3, Obtaining Authorization Server Metadata</a>
 * @since 5.6.0
 */
@Experimental
@FunctionalInterface
public interface AuthorizationServerMetadataProvider<T> {

    /**
     * Returns the metadata of the authorization server whose issuer identifier matches the requested path component.
     *
     * @param path The path component of the issuer identifier, which follows {@value AuthorizationServerMetadataConfiguration#PATH} in the request path and starts with a slash.
     *             {@code null} when the request targets {@value AuthorizationServerMetadataConfiguration#PATH} itself.
     * @param request The request
     * @return The metadata, or {@code null} if there is no authorization server for the path component, in which case the endpoint answers 404.
     */
    @Nullable
    AuthorizationServerMetadata get(@Nullable String path, @NonNull T request);
}
