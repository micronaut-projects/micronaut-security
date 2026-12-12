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
package io.micronaut.security.token.jwt.endpoints;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.order.Ordered;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.context.ServerContextPathProvider;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadata;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataConfiguration;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataCustomizer;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataUrls;
import io.micronaut.security.endpoints.metadata.PreparedEndpointUrl;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Publishes the URL of the {@link KeysController} as the {@code jwks_uri} of the OAuth 2.0 Authorization Server Metadata,
 * unless a {@code jwks_uri} is already set.
 * It runs before the customizers of the application, so that they see the derived {@code jwks_uri}.
 *
 * @since 5.6.0
 */
@Internal
@Requires(property = AuthorizationServerMetadataConfiguration.PROPERTY_ENABLED, value = StringUtils.TRUE)
@Requires(classes = HttpRequest.class)
@Requires(beans = { KeysController.class, ServerContextPathProvider.class })
@Singleton
final class JwksUriAuthorizationServerMetadataCustomizer implements AuthorizationServerMetadataCustomizer<HttpRequest<?>> {

    private static final Logger LOG = LoggerFactory.getLogger(JwksUriAuthorizationServerMetadataCustomizer.class);

    private final KeysControllerConfiguration keysControllerConfiguration;
    private final ServerContextPathProvider serverContextPathProvider;
    private final PreparedEndpointUrl jwksUri = new PreparedEndpointUrl();

    JwksUriAuthorizationServerMetadataCustomizer(KeysControllerConfiguration keysControllerConfiguration,
                                                 ServerContextPathProvider serverContextPathProvider) {
        this.keysControllerConfiguration = keysControllerConfiguration;
        this.serverContextPathProvider = serverContextPathProvider;
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }

    @Override
    public void customize(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull HttpRequest<?> request) {
        String issuer = builder.getIssuer();
        if (builder.getJwksUri() != null || issuer == null) {
            return;
        }
        builder.jwksUri(jwksUri.resolve(AuthorizationServerMetadataUrls.withLeadingSlash(keysControllerConfiguration.getPath()), AuthorizationServerMetadataUrls.origin(issuer),
            serverContextPathProvider, invalid -> LOG.warn("The keys endpoint path [{}] is not a valid path. jwks_uri is omitted.", invalid)));
    }
}
