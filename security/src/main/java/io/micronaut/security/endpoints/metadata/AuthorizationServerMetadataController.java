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

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Internal;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.PathVariable;
import io.micronaut.http.annotation.Produces;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Serves the OAuth 2.0 Authorization Server Metadata at {@value AuthorizationServerMetadataConfiguration#PATH},
 * and, for issuers with a path component, at {@value AuthorizationServerMetadataConfiguration#PATH} followed by the path component.
 * A {@code null} metadata is answered with 404, and so is a path which does not continue the well-known path with a slash,
 * such as {@code /.well-known/oauth-authorization-serverXYZ}, and so is the well-known path followed by a single slash.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8414#section-3">RFC 8414 Section 3, Obtaining Authorization Server Metadata</a>
 * @since 5.6.0
 */
@Internal
@Requires(classes = { Controller.class, HttpRequest.class })
@Requires(beans = AuthorizationServerMetadataProvider.class)
@Controller
class AuthorizationServerMetadataController {

    private static final Logger LOG = LoggerFactory.getLogger(AuthorizationServerMetadataController.class);

    private final AuthorizationServerMetadataProvider<HttpRequest<?>> provider;

    AuthorizationServerMetadataController(AuthorizationServerMetadataProvider<HttpRequest<?>> provider) {
        this.provider = provider;
    }

    @Secured(SecurityRule.IS_ANONYMOUS)
    @Produces(MediaType.APPLICATION_JSON)
    @Get(AuthorizationServerMetadataConfiguration.PATH)
    @Nullable
    AuthorizationServerMetadata metadata(@NonNull HttpRequest<?> request) {
        if (request.getPath().endsWith("/")) {
            // The router also matches this route with a trailing slash; that form is not the well-known URL of a root issuer.
            LOG.debug("The requested path ends with a slash. It answers 404.");
            return null;
        }
        return provider.get(null, request);
    }

    @Secured(SecurityRule.IS_ANONYMOUS)
    @Produces(MediaType.APPLICATION_JSON)
    @Get(AuthorizationServerMetadataConfiguration.PATH + "{path:.+}")
    @Nullable
    AuthorizationServerMetadata metadata(@NonNull @PathVariable String path, @NonNull HttpRequest<?> request) {
        if (!path.startsWith("/")) {
            LOG.debug("The requested path does not continue {} with a slash. It answers 404.", AuthorizationServerMetadataConfiguration.PATH);
            return null;
        }
        return provider.get(path, request);
    }
}
