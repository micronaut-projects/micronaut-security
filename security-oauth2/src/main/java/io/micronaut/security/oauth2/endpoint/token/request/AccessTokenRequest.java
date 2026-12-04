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
 * Access token request of the OAuth 2.0 authorization code grant. The client sends these parameters to the token
 * endpoint using the {@code application/x-www-form-urlencoded} format.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1.3">RFC 6749 4.1.3 Access Token Request</a>
 */
@Serdeable
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public class AccessTokenRequest {

    /**
     * The grant type for the authorization code grant.
     *
     * @since 5.6.0
     */
    public static final String GRANT_TYPE_AUTHORIZATION_CODE = "authorization_code";

    /**
     * REQUIRED. Value MUST be set to {@code authorization_code}.
     */
    @NonNull
    private final String grantType;

    /**
     * REQUIRED. The authorization code received from the authorization server.
     */
    @NonNull
    private final String code;

    /**
     * REQUIRED if the {@code redirect_uri} parameter was included in the authorization request. If included, its
     * value MUST be identical to the one in the authorization request.
     */
    @Nullable
    private final String redirectUri;

    /**
     * REQUIRED if the client is not authenticating with the authorization server.
     */
    @Nullable
    private final String clientId;

    /**
     * @param grantType Grant type. Value MUST be set to {@code authorization_code}.
     * @param code The authorization code received from the authorization server.
     * @param redirectUri Redirection URI, required if it was included in the authorization request. If included, its
     *                    value MUST be identical to the one in the authorization request.
     * @param clientId The client identifier, required if the client is not authenticating with the authorization server.
     * @since 5.6.0
     */
    public AccessTokenRequest(@NonNull String grantType,
                              @NonNull String code,
                              @Nullable String redirectUri,
                              @Nullable String clientId) {
        this.grantType = grantType;
        this.code = code;
        this.redirectUri = redirectUri;
        this.clientId = clientId;
    }

    /**
     * @return Grant type. Value MUST be set to {@code authorization_code}.
     * @since 5.6.0
     */
    @NonNull
    public String getGrantType() {
        return grantType;
    }

    /**
     * @return The authorization code received from the authorization server.
     * @since 5.6.0
     */
    @NonNull
    public String getCode() {
        return code;
    }

    /**
     * @return Redirection URI, required if it was included in the authorization request, and if included its value
     * must be identical to the one in the authorization request.
     * @since 5.6.0
     */
    @Nullable
    public String getRedirectUri() {
        return redirectUri;
    }

    /**
     * @return The client identifier, required if the client is not authenticating with the authorization server.
     * @since 5.6.0
     */
    @Nullable
    public String getClientId() {
        return clientId;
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
     * Builder for {@link AccessTokenRequest}. {@code code} is required. {@code grantType} defaults to
     * {@link #GRANT_TYPE_AUTHORIZATION_CODE}.
     *
     * @since 5.6.0
     */
    public static class Builder {
        private String grantType = GRANT_TYPE_AUTHORIZATION_CODE;
        @Nullable
        private String code;
        @Nullable
        private String redirectUri;
        @Nullable
        private String clientId;

        /**
         * Use {@link AccessTokenRequest#builder()}.
         *
         * @since 5.6.0
         */
        protected Builder() {
        }

        /**
         * @param grantType Grant type. Value MUST be set to {@code authorization_code}.
         * @return this builder
         * @since 5.6.0
         */
        @NonNull
        public Builder grantType(@NonNull String grantType) {
            this.grantType = grantType;
            return this;
        }

        /**
         * @param code The authorization code received from the authorization server.
         * @return this builder
         * @since 5.6.0
         */
        @NonNull
        public Builder code(@NonNull String code) {
            this.code = code;
            return this;
        }

        /**
         * @param redirectUri Redirection URI, required if it was included in the authorization request. If included,
         *                    its value MUST be identical to the one in the authorization request.
         * @return this builder
         * @since 5.6.0
         */
        @NonNull
        public Builder redirectUri(@Nullable String redirectUri) {
            this.redirectUri = redirectUri;
            return this;
        }

        /**
         * @param clientId The client identifier, required if the client is not authenticating with the authorization server.
         * @return this builder
         * @since 5.6.0
         */
        @NonNull
        public Builder clientId(@Nullable String clientId) {
            this.clientId = clientId;
            return this;
        }

        /**
         * Builds the access token request.
         *
         * @return The access token request
         * @throws NullPointerException if {@code grantType} or {@code code} is not set
         * @since 5.6.0
         */
        @NonNull
        public AccessTokenRequest build() {
            Objects.requireNonNull(grantType, "grantType must be set");
            Objects.requireNonNull(code, "code must be set");
            return new AccessTokenRequest(grantType, code, redirectUri, clientId);
        }
    }
}
