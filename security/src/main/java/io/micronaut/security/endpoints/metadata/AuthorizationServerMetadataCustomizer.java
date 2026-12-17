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
import io.micronaut.core.order.Ordered;
import org.jspecify.annotations.NonNull;

/**
 * Customizes the OAuth 2.0 Authorization Server Metadata built by {@link DefaultAuthorizationServerMetadataProvider}.
 * Every customizer bean is applied, in order, after the values from configuration and the values derived from the application's endpoints.
 * Use it to add claims such as {@code signed_metadata} or claims defined by later specifications with
 * {@link AuthorizationServerMetadata.Builder#additionalClaim(String, Object)}.
 * <p>
 * The customizers of Micronaut Security, such as the one which publishes {@code jwks_uri}, run with {@link Ordered#HIGHEST_PRECEDENCE}.
 * A customizer which needs the final document, for example to compute {@code signed_metadata}, should use {@link Ordered#LOWEST_PRECEDENCE}.
 * <p>
 * Customizers are called for every request to the endpoint, on the server's event loop. They must not block. Cache expensive values,
 * such as a {@code signed_metadata} JWS, per issuer instead of computing them on every request.
 * <p>
 * Do not change the issuer: customizers run after the requested path component has been matched against it, and RFC 8414 requires the
 * {@code issuer} of the document to be the issuer whose well-known URL was requested.
 *
 * @param <T> The request type
 * @since 5.6.0
 */
@Experimental
@FunctionalInterface
public interface AuthorizationServerMetadataCustomizer<T> extends Ordered {

    /**
     * Customizes the metadata.
     *
     * @param builder The metadata builder, already populated with the issuer, the configured values and the derived values
     * @param request The request
     */
    void customize(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull T request);
}
