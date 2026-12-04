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
 * Access token request of the OAuth 2.0 authorization code grant that authenticates the client using a JWT bearer assertion.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc7523/#section-2.2">RFC 7523 2.2 Using JWTs for Client Authentication</a>
 */
@Serdeable
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public class JwtBearerTokenAccessTokenRequest extends AccessTokenRequest {

    /**
     * The assertion type for JWT bearer client authentication.
     *
     * @since 5.6.0
     */
    public static final String CLIENT_ASSERTION_TYPE_JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    /**
     * REQUIRED. Identifies the client assertion as a JWT bearer assertion.
     */
    @NonNull
    private final String clientAssertionType;

    /**
     * REQUIRED. A single JWT used to authenticate the client.
     */
    @NonNull
    private final String clientAssertion;

    /**
     * @param grantType Grant type. Value MUST be set to {@code authorization_code}.
     * @param code The authorization code received from the authorization server.
     * @param redirectUri Redirection URI, required if it was included in the authorization request. If included, its
     *                    value MUST be identical to the one in the authorization request.
     * @param clientId The client identifier, required if the client is not authenticating with the authorization server.
     * @param clientAssertionType Assertion type. Value MUST be {@link #CLIENT_ASSERTION_TYPE_JWT_BEARER}.
     * @param clientAssertion A single JWT used to authenticate the client.
     * @since 5.6.0
     */
    public JwtBearerTokenAccessTokenRequest(@NonNull String grantType,
                                           @NonNull String code,
                                           @Nullable String redirectUri,
                                           @Nullable String clientId,
                                           @NonNull String clientAssertionType,
                                           @NonNull String clientAssertion) {
        super(grantType, code, redirectUri, clientId);
        this.clientAssertionType = clientAssertionType;
        this.clientAssertion = clientAssertion;
    }

    /**
     * @return The client assertion type.
     * @since 5.6.0
     */
    @NonNull
    public String getClientAssertionType() {
        return clientAssertionType;
    }

    /**
     * @return A single JWT used to authenticate the client.
     * @since 5.6.0
     */
    @NonNull
    public String getClientAssertion() {
        return clientAssertion;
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
     * Builder for {@link JwtBearerTokenAccessTokenRequest}. {@code code} and {@code clientAssertion} are required.
     * {@code grantType} defaults to {@link #GRANT_TYPE_AUTHORIZATION_CODE}, and {@code clientAssertionType} defaults
     * to {@link #CLIENT_ASSERTION_TYPE_JWT_BEARER}.
     *
     * @since 5.6.0
     */
    public static final class Builder extends AccessTokenRequest.Builder {
        private String clientAssertionType = CLIENT_ASSERTION_TYPE_JWT_BEARER;
        @Nullable
        private String clientAssertion;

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
         * @param clientAssertionType Assertion type. Value MUST be {@link #CLIENT_ASSERTION_TYPE_JWT_BEARER}.
         * @return this builder
         * @since 5.6.0
         */
        @NonNull
        public Builder clientAssertionType(@NonNull String clientAssertionType) {
            this.clientAssertionType = clientAssertionType;
            return this;
        }

        /**
         * @param clientAssertion A single JWT used to authenticate the client.
         * @return this builder
         * @since 5.6.0
         */
        @NonNull
        public Builder clientAssertion(@NonNull String clientAssertion) {
            this.clientAssertion = clientAssertion;
            return this;
        }

        /**
         * Builds the access token request.
         *
         * @return The access token request
         * @throws NullPointerException if {@code grantType}, {@code code}, {@code clientAssertionType} or {@code clientAssertion} is not set
         * @since 5.6.0
         */
        @Override
        @NonNull
        public JwtBearerTokenAccessTokenRequest build() {
            AccessTokenRequest request = super.build();
            Objects.requireNonNull(clientAssertionType, "clientAssertionType must be set");
            Objects.requireNonNull(clientAssertion, "clientAssertion must be set");
            return new JwtBearerTokenAccessTokenRequest(request.getGrantType(),
                request.getCode(),
                request.getRedirectUri(),
                request.getClientId(),
                clientAssertionType,
                clientAssertion);
        }
    }
}
