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
package io.micronaut.security.oauth2.endpoint.authorization.server;

import io.micronaut.core.annotation.Experimental;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * An authorization request of the authorization code grant that the authorization endpoint has validated: the client
 * is registered, the redirect URI is one of the client's redirect URLs and the other parameters are well-formed.
 *
 * @param clientId The client identifier.
 * @param redirectUri The {@code redirect_uri} parameter as the client sent it, or {@code null} if the request had none. The token endpoint compares it with the one of the access token request.
 * @param resolvedRedirectUri The redirect URI the user-agent is sent back to. It is always one of the client's registered redirect URLs.
 * @param scopes The requested scopes. Empty if the request had no {@code scope} parameter.
 * @param state The opaque {@code state} value of the client, or {@code null}.
 * @param codeChallenge The PKCE code challenge, or {@code null} if the request had none.
 * @param codeChallengeMethod The PKCE code challenge method, for example {@code S256}, or {@code null} if the request had no code challenge.
 * @param resources The resource indicators, the absolute URIs of the protected resources the client wants to access. Empty if the request had none.
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-4.1.1">RFC 6749 Section 4.1.1: Authorization Request</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-4.3">RFC 7636 Section 4.3</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc8707#section-2">RFC 8707 Section 2: Resource Parameter</a>
 * @since 5.6.0
 */
@Experimental
public record AuthorizationCodeRequest(
    @NonNull String clientId,
    @Nullable String redirectUri,
    @NonNull String resolvedRedirectUri,
    @NonNull List<String> scopes,
    @Nullable String state,
    @Nullable String codeChallenge,
    @Nullable String codeChallengeMethod,
    @NonNull List<String> resources
) {

    /**
     * @param clientId The client identifier
     * @param redirectUri The redirect URI as the client sent it
     * @param resolvedRedirectUri The redirect URI the user-agent is sent back to
     * @param scopes The requested scopes. {@code null} is treated as an empty list.
     * @param state The opaque state value of the client
     * @param codeChallenge The PKCE code challenge
     * @param codeChallengeMethod The PKCE code challenge method
     * @param resources The resource indicators. {@code null} is treated as an empty list.
     */
    public AuthorizationCodeRequest {
        scopes = scopes == null ? List.of() : List.copyOf(scopes);
        resources = resources == null ? List.of() : List.copyOf(resources);
    }
}
