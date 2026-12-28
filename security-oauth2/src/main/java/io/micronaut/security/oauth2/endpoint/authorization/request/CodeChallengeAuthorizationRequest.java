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

import io.micronaut.security.oauth2.endpoint.authorization.pkce.PkceChallenge;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.PlainPkceGenerator;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.S256PkceGenerator;
import io.micronaut.serde.annotation.Serdeable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.annotation.JsonNaming;

import java.util.Objects;

/**
 * Authorization request of the OAuth 2.0 authorization code grant with Proof Key for Code Exchange (PKCE). The client
 * sends the code challenge as part of the authorization request, in addition to the parameters of RFC 6749 Section
 * 4.1.1. The authorization server associates the code challenge and the code challenge method with the authorization
 * code it issues.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc7636/#section-4.3">RFC7636 4.3 Client Sends the Code Challenge with the Authorization Request</a>
 */
@Serdeable
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public class CodeChallengeAuthorizationRequest extends GenericAuthorizationRequest {

    /**
     * REQUIRED. Code challenge.
     */
    @NonNull
    private final String codeChallenge;

    /**
     * OPTIONAL, defaults to {@code plain} if not present in the request. Code verifier transformation method is
     * {@code S256} or {@code plain}.
     */
    @Nullable
    private final String codeChallengeMethod;

    /**
     * @param responseType Response type. Value MUST be set to {@code code}.
     * @param clientId The client identifier.
     * @param redirectUri Redirection URI to which the authorization server sends the user-agent back.
     * @param scope The scope of the access request, a list of space-delimited, case-sensitive strings.
     * @param state An opaque value used by the client to maintain state between the request and callback.
     * @param codeChallenge Code challenge derived from the code verifier.
     * @param codeChallengeMethod Code verifier transformation method, {@code S256} or {@code plain}. The authorization server defaults to {@code plain} if it is not present.
     */
    public CodeChallengeAuthorizationRequest(@NonNull String responseType,
                                             @NonNull String clientId,
                                             @Nullable String redirectUri,
                                             @Nullable String scope,
                                             @Nullable String state,
                                             @NonNull String codeChallenge,
                                             @Nullable String codeChallengeMethod) {
        super(responseType, clientId, redirectUri, scope, state);
        this.codeChallenge = codeChallenge;
        this.codeChallengeMethod = codeChallengeMethod;
    }

    /**
     * @return Code challenge derived from the code verifier.
     */
    @NonNull
    public String getCodeChallenge() {
        return codeChallenge;
    }

    /**
     * The authorization server defaults to {@link PlainPkceGenerator#CODE_CHALLENGE_METHOD_PLAIN} when the request
     * does not include it. Clients SHOULD use {@link S256PkceGenerator#CODE_CHALLENGE_METHOD_S256} if they are capable
     * of it.
     *
     * @return Code verifier transformation method, {@code S256} or {@code plain}, or {@code null} if not set.
     */
    @Nullable
    public String getCodeChallengeMethod() {
        return codeChallengeMethod;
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
     * Builder for {@link CodeChallengeAuthorizationRequest}.
     * {@code clientId} and {@code codeChallenge} are required. {@code responseType} defaults to
     * {@link GenericAuthorizationRequest#RESPONSE_TYPE_CODE}.
     */
    public static final class Builder extends GenericAuthorizationRequest.Builder {
        private String codeChallenge;
        private String codeChallengeMethod;

        private Builder() {
        }

        /**
         * @param codeChallenge Code challenge derived from the code verifier.
         * @return this builder
         */
        @NonNull
        public Builder codeChallenge(@NonNull String codeChallenge) {
            this.codeChallenge = codeChallenge;
            return this;
        }

        /**
         * @param codeChallengeMethod Code verifier transformation method, {@code S256} or {@code plain}.
         * @return this builder
         */
        @NonNull
        public Builder codeChallengeMethod(@Nullable String codeChallengeMethod) {
            this.codeChallengeMethod = codeChallengeMethod;
            return this;
        }

        /**
         * Sets the code challenge and the code challenge method from a PKCE challenge.
         *
         * @param pkceChallenge PKCE challenge
         * @return this builder
         */
        @NonNull
        public Builder pkceChallenge(@NonNull PkceChallenge pkceChallenge) {
            this.codeChallenge = pkceChallenge.getCodeChallenge();
            this.codeChallengeMethod = pkceChallenge.getCodeChallengeMethod();
            return this;
        }

        @Override
        @NonNull
        public Builder responseType(@NonNull String responseType) {
            super.responseType(responseType);
            return this;
        }

        @Override
        @NonNull
        public Builder clientId(@NonNull String clientId) {
            super.clientId(clientId);
            return this;
        }

        @Override
        @NonNull
        public Builder redirectUri(@Nullable String redirectUri) {
            super.redirectUri(redirectUri);
            return this;
        }

        @Override
        @NonNull
        public Builder scope(@Nullable String scope) {
            super.scope(scope);
            return this;
        }

        @Override
        @NonNull
        public Builder state(@Nullable String state) {
            super.state(state);
            return this;
        }

        /**
         * Builds the authorization request.
         *
         * @return The authorization request
         * @throws NullPointerException if {@code responseType}, {@code clientId} or {@code codeChallenge} is not set
         */
        @Override
        @NonNull
        public CodeChallengeAuthorizationRequest build() {
            GenericAuthorizationRequest request = super.build();
            Objects.requireNonNull(codeChallenge, "codeChallenge must be set");
            return new CodeChallengeAuthorizationRequest(request.getResponseType(),
                request.getClientId(),
                request.getRedirectUri(),
                request.getScope(),
                request.getState(),
                codeChallenge,
                codeChallengeMethod);
        }
    }
}
