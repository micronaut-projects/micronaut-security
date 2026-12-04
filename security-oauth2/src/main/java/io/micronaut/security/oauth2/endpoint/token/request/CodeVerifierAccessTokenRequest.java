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
package io.micronaut.security.oauth2.endpoint.token.request;

import io.micronaut.serde.annotation.Serdeable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.annotation.JsonNaming;

import java.util.Objects;

/**
 * Access token request of the OAuth 2.0 authorization code grant that includes a PKCE code verifier.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc7636/#section-4.5">RFC 7636 4.5 Client Sends the Authorization Code and the Code Verifier to the Token Endpoint</a>
 */
@Serdeable
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public class CodeVerifierAccessTokenRequest extends AccessTokenRequest {

    /**
     * REQUIRED if a {@code code_challenge} was included in the authorization request.
     */
    @NonNull
    private final String codeVerifier;

    /**
     * @param grantType Grant type. Value MUST be set to {@code authorization_code}.
     * @param code The authorization code received from the authorization server.
     * @param redirectUri Redirection URI, required if it was included in the authorization request. If included, its
     *                    value MUST be identical to the one in the authorization request.
     * @param clientId The client identifier, required if the client is not authenticating with the authorization server.
     * @param codeVerifier PKCE code verifier, required if a code challenge was included in the authorization request.
     * @since 5.6.0
     */
    public CodeVerifierAccessTokenRequest(@NonNull String grantType,
                                          @NonNull String code,
                                          @Nullable String redirectUri,
                                          @Nullable String clientId,
                                          @NonNull String codeVerifier) {
        super(grantType, code, redirectUri, clientId);
        this.codeVerifier = codeVerifier;
    }

    /**
     * @return PKCE code verifier, required if a code challenge was included in the authorization request.
     * @since 5.6.0
     */
    @NonNull
    public String getCodeVerifier() {
        return codeVerifier;
    }

    /**
     * Creates a new builder instance.
     *
     * @return The builder
     * @since 5.6.0
     */
    @NonNull
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builder for {@link CodeVerifierAccessTokenRequest}. {@code code} and {@code codeVerifier} are required.
     * {@code grantType} defaults to {@link #GRANT_TYPE_AUTHORIZATION_CODE}.
     *
     * @since 5.6.0
     */
    public static final class Builder extends AccessTokenRequest.Builder {
        @Nullable
        private String codeVerifier;

        private Builder() {
        }

        /**
         * @param grantType Grant type. Value MUST be set to {@code authorization_code}.
         * @return this builder
         * @since 5.6.0
         */
        @Override
        @NonNull
        public Builder grantType(@NonNull String grantType) {
            super.grantType(grantType);
            return this;
        }

        /**
         * @param code The authorization code received from the authorization server.
         * @return this builder
         * @since 5.6.0
         */
        @Override
        @NonNull
        public Builder code(@NonNull String code) {
            super.code(code);
            return this;
        }

        /**
         * @param redirectUri Redirection URI, required if it was included in the authorization request. If included,
         *                    its value MUST be identical to the one in the authorization request.
         * @return this builder
         * @since 5.6.0
         */
        @Override
        @NonNull
        public Builder redirectUri(@Nullable String redirectUri) {
            super.redirectUri(redirectUri);
            return this;
        }

        /**
         * @param clientId The client identifier, required if the client is not authenticating with the authorization server.
         * @return this builder
         * @since 5.6.0
         */
        @Override
        @NonNull
        public Builder clientId(@Nullable String clientId) {
            super.clientId(clientId);
            return this;
        }

        /**
         * @param codeVerifier PKCE code verifier, required if a code challenge was included in the authorization request.
         * @return this builder
         * @since 5.6.0
         */
        @NonNull
        public Builder codeVerifier(@NonNull String codeVerifier) {
            this.codeVerifier = codeVerifier;
            return this;
        }

        /**
         * Builds the access token request.
         *
         * @return The access token request
         * @throws NullPointerException if {@code grantType}, {@code code} or {@code codeVerifier} is not set
         * @since 5.6.0
         */
        @Override
        @NonNull
        public CodeVerifierAccessTokenRequest build() {
            AccessTokenRequest request = super.build();
            Objects.requireNonNull(codeVerifier, "codeVerifier must be set");
            return new CodeVerifierAccessTokenRequest(request.getGrantType(),
                request.getCode(),
                request.getRedirectUri(),
                request.getClientId(),
                codeVerifier);
        }
    }
}
