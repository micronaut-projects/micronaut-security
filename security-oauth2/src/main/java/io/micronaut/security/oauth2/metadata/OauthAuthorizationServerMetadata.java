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

import com.fasterxml.jackson.annotation.JsonProperty;
import io.micronaut.core.annotation.Experimental;
import io.micronaut.serde.annotation.Serdeable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Objects;

/**
 * OAuth 2.0 Authorization Server Metadata as defined in RFC 8414.
 *
 * @param issuer The authorization server's issuer identifier, a URL that uses the https scheme and has no query or fragment components.
 * @param authorizationEndpoint URL of the authorization server's authorization endpoint. Required unless no grant types that use the authorization endpoint are supported.
 * @param tokenEndpoint URL of the authorization server's token endpoint. Required unless only the implicit grant type is supported.
 * @param jwksUri URL of the authorization server's JWK Set document, which contains the signing keys the client uses to validate signatures from the authorization server.
 * @param registrationEndpoint URL of the authorization server's OAuth 2.0 Dynamic Client Registration endpoint (RFC 7591).
 * @param scopesSupported JSON array containing a list of the OAuth 2.0 scope values that this authorization server supports. Recommended.
 * @param responseTypesSupported JSON array containing a list of the OAuth 2.0 response_type values that this authorization server supports.
 * @param responseModesSupported JSON array containing a list of the OAuth 2.0 response_mode values that this authorization server supports. If omitted, the default is ["query", "fragment"].
 * @param grantTypesSupported JSON array containing a list of the OAuth 2.0 grant type values that this authorization server supports. If omitted, the default is ["authorization_code", "implicit"].
 * @param tokenEndpointAuthMethodsSupported JSON array containing a list of client authentication methods supported by the token endpoint. If omitted, the default is client_secret_basic.
 * @param tokenEndpointAuthSigningAlgValuesSupported JSON array containing a list of the JWS signing algorithms (alg values) supported by the token endpoint for the signature on the JWT used to authenticate the client. Must be present if private_key_jwt or client_secret_jwt is supported. The value none must not be used.
 * @param serviceDocumentation URL of a page containing human-readable information that developers might want or need to know when using the authorization server.
 * @param uiLocalesSupported Languages and scripts supported for the user interface, represented as a JSON array of language tag values from BCP 47 (RFC 5646).
 * @param opPolicyUri URL that the authorization server provides to the person registering the client to read about the authorization server's requirements on how the client can use the data provided by the authorization server.
 * @param opTosUri URL that the authorization server provides to the person registering the client to read about the authorization server's terms of service.
 * @param revocationEndpoint URL of the authorization server's OAuth 2.0 revocation endpoint (RFC 7009).
 * @param revocationEndpointAuthMethodsSupported JSON array containing a list of client authentication methods supported by the revocation endpoint. If omitted, the default is client_secret_basic.
 * @param revocationEndpointAuthSigningAlgValuesSupported JSON array containing a list of the JWS signing algorithms (alg values) supported by the revocation endpoint for the signature on the JWT used to authenticate the client. Must be present if private_key_jwt or client_secret_jwt is supported. The value none must not be used.
 * @param introspectionEndpoint URL of the authorization server's OAuth 2.0 introspection endpoint (RFC 7662).
 * @param introspectionEndpointAuthMethodsSupported JSON array containing a list of client authentication methods supported by the introspection endpoint. If omitted, the supported methods must be determined by other means.
 * @param introspectionEndpointAuthSigningAlgValuesSupported JSON array containing a list of the JWS signing algorithms (alg values) supported by the introspection endpoint for the signature on the JWT used to authenticate the client. Must be present if private_key_jwt or client_secret_jwt is supported. The value none must not be used.
 * @param codeChallengeMethodsSupported JSON array containing a list of Proof Key for Code Exchange (PKCE, RFC 7636) code challenge methods supported by this authorization server. If omitted, the authorization server does not support PKCE.
 * @param signedMetadata A JWT containing metadata values about the authorization server as claims, signed or MACed with JWS (RFC 8414 Section 2.1).
 * @author Sergio del Amo
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8414#section-2">RFC 8414 Section 2: Authorization Server Metadata</a>
 * @since 5.6.0
 */
@Serdeable
@Experimental
public record OauthAuthorizationServerMetadata(
    @NonNull
    String issuer,

    @JsonProperty("authorization_endpoint")
    @Nullable
    String authorizationEndpoint,

    @JsonProperty("token_endpoint")
    @Nullable
    String tokenEndpoint,

    @JsonProperty("jwks_uri")
    @Nullable
    String jwksUri,

    @JsonProperty("registration_endpoint")
    @Nullable
    String registrationEndpoint,

    @JsonProperty("scopes_supported")
    @Nullable
    List<String> scopesSupported,

    @JsonProperty("response_types_supported")
    @NonNull
    List<String> responseTypesSupported,

    @JsonProperty("response_modes_supported")
    @Nullable
    List<String> responseModesSupported,

    @JsonProperty("grant_types_supported")
    @Nullable
    List<String> grantTypesSupported,

    @JsonProperty("token_endpoint_auth_methods_supported")
    @Nullable
    List<String> tokenEndpointAuthMethodsSupported,

    @JsonProperty("token_endpoint_auth_signing_alg_values_supported")
    @Nullable
    List<String> tokenEndpointAuthSigningAlgValuesSupported,

    @JsonProperty("service_documentation")
    @Nullable
    String serviceDocumentation,

    @JsonProperty("ui_locales_supported")
    @Nullable
    List<String> uiLocalesSupported,

    @JsonProperty("op_policy_uri")
    @Nullable
    String opPolicyUri,

    @JsonProperty("op_tos_uri")
    @Nullable
    String opTosUri,

    @JsonProperty("revocation_endpoint")
    @Nullable
    String revocationEndpoint,

    @JsonProperty("revocation_endpoint_auth_methods_supported")
    @Nullable
    List<String> revocationEndpointAuthMethodsSupported,

    @JsonProperty("revocation_endpoint_auth_signing_alg_values_supported")
    @Nullable
    List<String> revocationEndpointAuthSigningAlgValuesSupported,

    @JsonProperty("introspection_endpoint")
    @Nullable
    String introspectionEndpoint,

    @JsonProperty("introspection_endpoint_auth_methods_supported")
    @Nullable
    List<String> introspectionEndpointAuthMethodsSupported,

    @JsonProperty("introspection_endpoint_auth_signing_alg_values_supported")
    @Nullable
    List<String> introspectionEndpointAuthSigningAlgValuesSupported,

    @JsonProperty("code_challenge_methods_supported")
    @Nullable
    List<String> codeChallengeMethodsSupported,

    @JsonProperty("signed_metadata")
    @Nullable
    String signedMetadata
) {
    /**
     * Creates a new builder.
     *
     * @return A builder instance.
     */
    @NonNull
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builder for {@link OauthAuthorizationServerMetadata}.
     */
    public static final class Builder {
        private String issuer;
        private String authorizationEndpoint;
        private String tokenEndpoint;
        private String jwksUri;
        private String registrationEndpoint;
        private List<String> scopesSupported;
        private List<String> responseTypesSupported;
        private List<String> responseModesSupported;
        private List<String> grantTypesSupported;
        private List<String> tokenEndpointAuthMethodsSupported;
        private List<String> tokenEndpointAuthSigningAlgValuesSupported;
        private String serviceDocumentation;
        private List<String> uiLocalesSupported;
        private String opPolicyUri;
        private String opTosUri;
        private String revocationEndpoint;
        private List<String> revocationEndpointAuthMethodsSupported;
        private List<String> revocationEndpointAuthSigningAlgValuesSupported;
        private String introspectionEndpoint;
        private List<String> introspectionEndpointAuthMethodsSupported;
        private List<String> introspectionEndpointAuthSigningAlgValuesSupported;
        private List<String> codeChallengeMethodsSupported;
        private String signedMetadata;

        /**
         * @param issuer The authorization server's issuer identifier, a URL that uses the https scheme and has no query or fragment components.
         * @return The builder
         */
        @NonNull
        public Builder issuer(@NonNull String issuer) {
            this.issuer = issuer;
            return this;
        }

        /**
         * @param authorizationEndpoint URL of the authorization server's authorization endpoint. Required unless no grant types that use the authorization endpoint are supported.
         * @return The builder
         */
        @NonNull
        public Builder authorizationEndpoint(@Nullable String authorizationEndpoint) {
            this.authorizationEndpoint = authorizationEndpoint;
            return this;
        }

        /**
         * @param tokenEndpoint URL of the authorization server's token endpoint. Required unless only the implicit grant type is supported.
         * @return The builder
         */
        @NonNull
        public Builder tokenEndpoint(@Nullable String tokenEndpoint) {
            this.tokenEndpoint = tokenEndpoint;
            return this;
        }

        /**
         * @param jwksUri URL of the authorization server's JWK Set document, which contains the signing keys the client uses to validate signatures from the authorization server.
         * @return The builder
         */
        @NonNull
        public Builder jwksUri(@Nullable String jwksUri) {
            this.jwksUri = jwksUri;
            return this;
        }

        /**
         * @param registrationEndpoint URL of the authorization server's OAuth 2.0 Dynamic Client Registration endpoint (RFC 7591).
         * @return The builder
         */
        @NonNull
        public Builder registrationEndpoint(@Nullable String registrationEndpoint) {
            this.registrationEndpoint = registrationEndpoint;
            return this;
        }

        /**
         * @param scopesSupported JSON array containing a list of the OAuth 2.0 scope values that this authorization server supports. Recommended.
         * @return The builder
         */
        @NonNull
        public Builder scopesSupported(@Nullable List<String> scopesSupported) {
            this.scopesSupported = scopesSupported;
            return this;
        }

        /**
         * @param responseTypesSupported JSON array containing a list of the OAuth 2.0 response_type values that this authorization server supports.
         * @return The builder
         */
        @NonNull
        public Builder responseTypesSupported(@NonNull List<String> responseTypesSupported) {
            this.responseTypesSupported = responseTypesSupported;
            return this;
        }

        /**
         * @param responseModesSupported JSON array containing a list of the OAuth 2.0 response_mode values that this authorization server supports. If omitted, the default is ["query", "fragment"].
         * @return The builder
         */
        @NonNull
        public Builder responseModesSupported(@Nullable List<String> responseModesSupported) {
            this.responseModesSupported = responseModesSupported;
            return this;
        }

        /**
         * @param grantTypesSupported JSON array containing a list of the OAuth 2.0 grant type values that this authorization server supports. If omitted, the default is ["authorization_code", "implicit"].
         * @return The builder
         */
        @NonNull
        public Builder grantTypesSupported(@Nullable List<String> grantTypesSupported) {
            this.grantTypesSupported = grantTypesSupported;
            return this;
        }

        /**
         * @param tokenEndpointAuthMethodsSupported JSON array containing a list of client authentication methods supported by the token endpoint. If omitted, the default is client_secret_basic.
         * @return The builder
         */
        @NonNull
        public Builder tokenEndpointAuthMethodsSupported(@Nullable List<String> tokenEndpointAuthMethodsSupported) {
            this.tokenEndpointAuthMethodsSupported = tokenEndpointAuthMethodsSupported;
            return this;
        }

        /**
         * @param tokenEndpointAuthSigningAlgValuesSupported JSON array containing a list of the JWS signing algorithms (alg values) supported by the token endpoint for the signature on the JWT used to authenticate the client. Must be present if private_key_jwt or client_secret_jwt is supported. The value none must not be used.
         * @return The builder
         */
        @NonNull
        public Builder tokenEndpointAuthSigningAlgValuesSupported(@Nullable List<String> tokenEndpointAuthSigningAlgValuesSupported) {
            this.tokenEndpointAuthSigningAlgValuesSupported = tokenEndpointAuthSigningAlgValuesSupported;
            return this;
        }

        /**
         * @param serviceDocumentation URL of a page containing human-readable information that developers might want or need to know when using the authorization server.
         * @return The builder
         */
        @NonNull
        public Builder serviceDocumentation(@Nullable String serviceDocumentation) {
            this.serviceDocumentation = serviceDocumentation;
            return this;
        }

        /**
         * @param uiLocalesSupported Languages and scripts supported for the user interface, represented as a JSON array of language tag values from BCP 47 (RFC 5646).
         * @return The builder
         */
        @NonNull
        public Builder uiLocalesSupported(@Nullable List<String> uiLocalesSupported) {
            this.uiLocalesSupported = uiLocalesSupported;
            return this;
        }

        /**
         * @param opPolicyUri URL that the authorization server provides to the person registering the client to read about the authorization server's requirements on how the client can use the data provided by the authorization server.
         * @return The builder
         */
        @NonNull
        public Builder opPolicyUri(@Nullable String opPolicyUri) {
            this.opPolicyUri = opPolicyUri;
            return this;
        }

        /**
         * @param opTosUri URL that the authorization server provides to the person registering the client to read about the authorization server's terms of service.
         * @return The builder
         */
        @NonNull
        public Builder opTosUri(@Nullable String opTosUri) {
            this.opTosUri = opTosUri;
            return this;
        }

        /**
         * @param revocationEndpoint URL of the authorization server's OAuth 2.0 revocation endpoint (RFC 7009).
         * @return The builder
         */
        @NonNull
        public Builder revocationEndpoint(@Nullable String revocationEndpoint) {
            this.revocationEndpoint = revocationEndpoint;
            return this;
        }

        /**
         * @param revocationEndpointAuthMethodsSupported JSON array containing a list of client authentication methods supported by the revocation endpoint. If omitted, the default is client_secret_basic.
         * @return The builder
         */
        @NonNull
        public Builder revocationEndpointAuthMethodsSupported(@Nullable List<String> revocationEndpointAuthMethodsSupported) {
            this.revocationEndpointAuthMethodsSupported = revocationEndpointAuthMethodsSupported;
            return this;
        }

        /**
         * @param revocationEndpointAuthSigningAlgValuesSupported JSON array containing a list of the JWS signing algorithms (alg values) supported by the revocation endpoint for the signature on the JWT used to authenticate the client. Must be present if private_key_jwt or client_secret_jwt is supported. The value none must not be used.
         * @return The builder
         */
        @NonNull
        public Builder revocationEndpointAuthSigningAlgValuesSupported(@Nullable List<String> revocationEndpointAuthSigningAlgValuesSupported) {
            this.revocationEndpointAuthSigningAlgValuesSupported = revocationEndpointAuthSigningAlgValuesSupported;
            return this;
        }

        /**
         * @param introspectionEndpoint URL of the authorization server's OAuth 2.0 introspection endpoint (RFC 7662).
         * @return The builder
         */
        @NonNull
        public Builder introspectionEndpoint(@Nullable String introspectionEndpoint) {
            this.introspectionEndpoint = introspectionEndpoint;
            return this;
        }

        /**
         * @param introspectionEndpointAuthMethodsSupported JSON array containing a list of client authentication methods supported by the introspection endpoint. If omitted, the supported methods must be determined by other means.
         * @return The builder
         */
        @NonNull
        public Builder introspectionEndpointAuthMethodsSupported(@Nullable List<String> introspectionEndpointAuthMethodsSupported) {
            this.introspectionEndpointAuthMethodsSupported = introspectionEndpointAuthMethodsSupported;
            return this;
        }

        /**
         * @param introspectionEndpointAuthSigningAlgValuesSupported JSON array containing a list of the JWS signing algorithms (alg values) supported by the introspection endpoint for the signature on the JWT used to authenticate the client. Must be present if private_key_jwt or client_secret_jwt is supported. The value none must not be used.
         * @return The builder
         */
        @NonNull
        public Builder introspectionEndpointAuthSigningAlgValuesSupported(@Nullable List<String> introspectionEndpointAuthSigningAlgValuesSupported) {
            this.introspectionEndpointAuthSigningAlgValuesSupported = introspectionEndpointAuthSigningAlgValuesSupported;
            return this;
        }

        /**
         * @param codeChallengeMethodsSupported JSON array containing a list of Proof Key for Code Exchange (PKCE, RFC 7636) code challenge methods supported by this authorization server. If omitted, the authorization server does not support PKCE.
         * @return The builder
         */
        @NonNull
        public Builder codeChallengeMethodsSupported(@Nullable List<String> codeChallengeMethodsSupported) {
            this.codeChallengeMethodsSupported = codeChallengeMethodsSupported;
            return this;
        }

        /**
         * @param signedMetadata A JWT containing metadata values about the authorization server as claims, signed or MACed with JWS (RFC 8414 Section 2.1).
         * @return The builder
         */
        @NonNull
        public Builder signedMetadata(@Nullable String signedMetadata) {
            this.signedMetadata = signedMetadata;
            return this;
        }

        /**
         * Builds the {@link OauthAuthorizationServerMetadata} instance.
         *
         * @return A new {@link OauthAuthorizationServerMetadata}
         * @throws NullPointerException if issuer or responseTypesSupported is not set
         */
        @NonNull
        public OauthAuthorizationServerMetadata build() {
            Objects.requireNonNull(issuer, "issuer must not be null");
            Objects.requireNonNull(responseTypesSupported, "responseTypesSupported must not be null");
            return new OauthAuthorizationServerMetadata(
                issuer,
                authorizationEndpoint,
                tokenEndpoint,
                jwksUri,
                registrationEndpoint,
                scopesSupported,
                responseTypesSupported,
                responseModesSupported,
                grantTypesSupported,
                tokenEndpointAuthMethodsSupported,
                tokenEndpointAuthSigningAlgValuesSupported,
                serviceDocumentation,
                uiLocalesSupported,
                opPolicyUri,
                opTosUri,
                revocationEndpoint,
                revocationEndpointAuthMethodsSupported,
                revocationEndpointAuthSigningAlgValuesSupported,
                introspectionEndpoint,
                introspectionEndpointAuthMethodsSupported,
                introspectionEndpointAuthSigningAlgValuesSupported,
                codeChallengeMethodsSupported,
                signedMetadata
            );
        }
    }
}
