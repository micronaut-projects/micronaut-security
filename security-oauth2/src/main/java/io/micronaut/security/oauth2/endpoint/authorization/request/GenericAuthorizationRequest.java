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
package io.micronaut.security.oauth2.endpoint.authorization.request;

import io.micronaut.serde.annotation.Serdeable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.annotation.JsonNaming;

import java.util.Objects;

/**
 * Authorization request of the OAuth 2.0 authorization code grant. The client constructs the request URI by adding
 * these parameters to the query component of the authorization endpoint URI, using the
 * {@code application/x-www-form-urlencoded} format.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1.1">RFC6749 4.1.1 Authorization request</a>
 */
@Serdeable
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public class GenericAuthorizationRequest {

    /**
     * The value of the {@code response_type} parameter of the authorization code grant.
     */
    public static final String RESPONSE_TYPE_CODE = "code";

    /**
     * REQUIRED. Value MUST be set to {@code code}.
     */
    @NonNull
    private final String responseType;

    /**
     * REQUIRED. The client identifier as described in RFC 6749 Section 2.2.
     */
    @NonNull
    private final String clientId;

    /**
     * OPTIONAL. As described in RFC 6749 Section 3.1.2.
     */
    @Nullable
    private final String redirectUri;

    /**
     * OPTIONAL. The scope of the access request as described by RFC 6749 Section 3.3.
     */
    @Nullable
    private final String scope;

    /**
     * RECOMMENDED. An opaque value used by the client to maintain state between the request and callback.
     */
    @Nullable
    private final String state;

    /**
     * @param responseType Response type. Value MUST be set to {@code code}.
     * @param clientId The client identifier.
     * @param redirectUri Redirection URI to which the authorization server sends the user-agent back.
     * @param scope The scope of the access request, a list of space-delimited, case-sensitive strings.
     * @param state An opaque value used by the client to maintain state between the request and callback.
     */
    public GenericAuthorizationRequest(@NonNull String responseType,
                                       @NonNull String clientId,
                                       @Nullable String redirectUri,
                                       @Nullable String scope,
                                       @Nullable String state) {
        this.responseType = responseType;
        this.clientId = clientId;
        this.redirectUri = redirectUri;
        this.scope = scope;
        this.state = state;
    }

    /**
     * @return Response type. Value MUST be set to {@code code}.
     */
    @NonNull
    public String getResponseType() {
        return responseType;
    }

    /**
     * @return The client identifier as described in RFC 6749 Section 2.2.
     */
    @NonNull
    public String getClientId() {
        return clientId;
    }

    /**
     * @return Redirection URI to which the authorization server sends the user-agent back once access is granted or
     * denied, as described in RFC 6749 Section 3.1.2.
     */
    @Nullable
    public String getRedirectUri() {
        return redirectUri;
    }

    /**
     * @return The scope of the access request as described by RFC 6749 Section 3.3: a list of space-delimited,
     * case-sensitive strings.
     */
    @Nullable
    public String getScope() {
        return scope;
    }

    /**
     * The authorization server includes this value when redirecting the user-agent back to the client. The parameter
     * SHOULD be used for preventing cross-site request forgery as described in RFC 6749 Section 10.12.
     *
     * @return An opaque value used by the client to maintain state between the request and callback.
     */
    @Nullable
    public String getState() {
        return state;
    }

    /**
     * Creates a new builder instance.
     *
     * @return The builder
     */
    @NonNull
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builder for {@link GenericAuthorizationRequest}.
     * {@code clientId} is required. {@code responseType} defaults to {@link #RESPONSE_TYPE_CODE}.
     */
    public static class Builder {
        private String responseType = RESPONSE_TYPE_CODE;
        private String clientId;
        private String redirectUri;
        private String scope;
        private String state;

        /**
         * Use {@link GenericAuthorizationRequest#builder()} or the builder of a subclass.
         */
        protected Builder() {
        }

        /**
         * @param responseType Response type. Value MUST be set to {@code code}.
         * @return this builder
         */
        @NonNull
        public Builder responseType(@NonNull String responseType) {
            this.responseType = responseType;
            return this;
        }

        /**
         * @param clientId The client identifier as described in RFC 6749 Section 2.2.
         * @return this builder
         */
        @NonNull
        public Builder clientId(@NonNull String clientId) {
            this.clientId = clientId;
            return this;
        }

        /**
         * @param redirectUri Redirection URI to which the authorization server sends the user-agent back, as described in RFC 6749 Section 3.1.2.
         * @return this builder
         */
        @NonNull
        public Builder redirectUri(@Nullable String redirectUri) {
            this.redirectUri = redirectUri;
            return this;
        }

        /**
         * @param scope The scope of the access request as described by RFC 6749 Section 3.3: a list of space-delimited, case-sensitive strings.
         * @return this builder
         */
        @NonNull
        public Builder scope(@Nullable String scope) {
            this.scope = scope;
            return this;
        }

        /**
         * @param state An opaque value used by the client to maintain state between the request and callback.
         * @return this builder
         */
        @NonNull
        public Builder state(@Nullable String state) {
            this.state = state;
            return this;
        }

        /**
         * Builds the authorization request.
         *
         * @return The authorization request
         * @throws NullPointerException if {@code responseType} or {@code clientId} is not set
         */
        @NonNull
        public GenericAuthorizationRequest build() {
            Objects.requireNonNull(responseType, "responseType must be set");
            Objects.requireNonNull(clientId, "clientId must be set");
            return new GenericAuthorizationRequest(responseType, clientId, redirectUri, scope, state);
        }
    }
}
