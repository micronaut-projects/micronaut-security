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
package io.micronaut.security.oauth2.metadata;

import io.micronaut.security.endpoints.ControllerConfiguration;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Configuration for {@link OauthAuthorizationServerController}, which exposes the OAuth 2.0 Authorization Server Metadata document.
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc8414">RFC 8414: OAuth 2.0 Authorization Server Metadata</a>
 * @since 5.6.0
 */
public interface OauthAuthorizationServerControllerConfiguration extends ControllerConfiguration {

    /**
     * The authorization server's issuer identifier, published as the {@code issuer} metadata value.
     * It is a URL that uses the https scheme and has no query or fragment components.
     *
     * @return The issuer identifier, or {@code null} if not configured.
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8414#section-2">RFC 8414 Section 2</a>
     */
    @Nullable
    String getIssuer();

    /**
     * The OAuth 2.0 scope values that this authorization server supports, published as the {@code scopes_supported}
     * metadata value. The server may leave out some of the scopes it supports.
     *
     * @return The supported scopes, or {@code null} if not configured, in which case {@code scopes_supported} is not published.
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8414#section-2">RFC 8414 Section 2</a>
     * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-3.3">RFC 6749 3.3 Access Token Scope</a>
     */
    @Nullable
    List<String> getScopesSupported();

    /**
     * The Proof Key for Code Exchange (PKCE) code challenge methods that this authorization server accepts, published
     * as the {@code code_challenge_methods_supported} metadata value. Each method needs a
     * {@link io.micronaut.security.oauth2.endpoint.authorization.pkce.CodeChallengeMethod} bean of the same name.
     *
     * @return The supported code challenge methods. An empty list means the authorization server accepts no code challenge.
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8414#section-2">RFC 8414 Section 2</a>
     * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-4.2">RFC 7636 Section 4.2</a>
     */
    @NonNull
    List<String> getCodeChallengeMethodsSupported();
}
