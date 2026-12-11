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
import io.micronaut.security.authentication.Authentication;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.util.List;

/**
 * What the authorization server remembers about an authorization code it issued. The token endpoint needs it to
 * exchange the code for an access token.
 *
 * @param clientId The client identifier the code was issued to. The code must only be redeemed by this client.
 * @param redirectUri The {@code redirect_uri} parameter of the authorization request, or {@code null} if it had none. If present, the access token request must include an identical value.
 * @param scopes The scopes the resource owner granted.
 * @param codeChallenge The PKCE code challenge, or {@code null} if the authorization request had none.
 * @param codeChallengeMethod The PKCE code challenge method, or {@code null} if the authorization request had no code challenge.
 * @param resources The resource indicators of the authorization request.
 * @param authentication The resource owner who granted the authorization.
 * @param expiresAt When the code expires. An expired code must not be redeemed.
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2">RFC 6749 Section 4.1.2: Authorization Response</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3">RFC 6749 Section 4.1.3: Access Token Request</a>
 * @since 5.6.0
 */
@Experimental
public record AuthorizationCodeDetails(
    @NonNull String clientId,
    @Nullable String redirectUri,
    @NonNull List<String> scopes,
    @Nullable String codeChallenge,
    @Nullable String codeChallengeMethod,
    @NonNull List<String> resources,
    @NonNull Authentication authentication,
    @NonNull Instant expiresAt
) {

    /**
     * @param clientId The client identifier the code was issued to
     * @param redirectUri The redirect URI of the authorization request
     * @param scopes The granted scopes. {@code null} is treated as an empty list.
     * @param codeChallenge The PKCE code challenge
     * @param codeChallengeMethod The PKCE code challenge method
     * @param resources The resource indicators. {@code null} is treated as an empty list.
     * @param authentication The resource owner
     * @param expiresAt When the code expires
     */
    public AuthorizationCodeDetails {
        scopes = scopes == null ? List.of() : List.copyOf(scopes);
        resources = resources == null ? List.of() : List.copyOf(resources);
    }

    /**
     * @param now The current instant
     * @return {@code true} if the code can no longer be redeemed
     */
    public boolean isExpired(@NonNull Instant now) {
        return !now.isBefore(expiresAt);
    }
}
