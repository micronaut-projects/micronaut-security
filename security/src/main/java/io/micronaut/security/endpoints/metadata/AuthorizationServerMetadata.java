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

import com.fasterxml.jackson.annotation.JsonAnyGetter;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.micronaut.core.annotation.Experimental;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.core.util.StringUtils;
import io.micronaut.serde.annotation.Serdeable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * OAuth 2.0 Authorization Server Metadata.
 * Claims which are null or empty are not serialized. Claims which this class does not model, for example {@code signed_metadata}
 * or claims defined by later specifications, are kept in {@link #getAdditionalClaims()}.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8414#section-2">RFC 8414 Section 2, Authorization Server Metadata</a>
 * @since 5.6.0
 */
@Experimental
@Serdeable.Serializable
@JsonInclude(JsonInclude.Include.NON_EMPTY)
public final class AuthorizationServerMetadata {

    private static final Set<String> STANDARD_CLAIMS = Set.of(
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "registration_endpoint",
        "scopes_supported",
        "response_types_supported",
        "response_modes_supported",
        "grant_types_supported",
        "token_endpoint_auth_methods_supported",
        "token_endpoint_auth_signing_alg_values_supported",
        "service_documentation",
        "ui_locales_supported",
        "op_policy_uri",
        "op_tos_uri",
        "revocation_endpoint",
        "revocation_endpoint_auth_methods_supported",
        "revocation_endpoint_auth_signing_alg_values_supported",
        "introspection_endpoint",
        "introspection_endpoint_auth_methods_supported",
        "introspection_endpoint_auth_signing_alg_values_supported",
        "code_challenge_methods_supported"
    );

    @NonNull
    private final String issuer;

    @Nullable
    private final String authorizationEndpoint;

    @Nullable
    private final String tokenEndpoint;

    @Nullable
    private final String jwksUri;

    @Nullable
    private final String registrationEndpoint;

    @Nullable
    private final List<String> scopesSupported;

    @Nullable
    private final List<String> responseTypesSupported;

    @Nullable
    private final List<String> responseModesSupported;

    @Nullable
    private final List<String> grantTypesSupported;

    @Nullable
    private final List<String> tokenEndpointAuthMethodsSupported;

    @Nullable
    private final List<String> tokenEndpointAuthSigningAlgValuesSupported;

    @Nullable
    private final String serviceDocumentation;

    @Nullable
    private final List<String> uiLocalesSupported;

    @Nullable
    private final String opPolicyUri;

    @Nullable
    private final String opTosUri;

    @Nullable
    private final String revocationEndpoint;

    @Nullable
    private final List<String> revocationEndpointAuthMethodsSupported;

    @Nullable
    private final List<String> revocationEndpointAuthSigningAlgValuesSupported;

    @Nullable
    private final String introspectionEndpoint;

    @Nullable
    private final List<String> introspectionEndpointAuthMethodsSupported;

    @Nullable
    private final List<String> introspectionEndpointAuthSigningAlgValuesSupported;

    @Nullable
    private final List<String> codeChallengeMethodsSupported;

    @NonNull
    private final Map<String, Object> additionalClaims;

    private AuthorizationServerMetadata(@NonNull Builder builder) {
        this.issuer = builder.issuer;
        this.authorizationEndpoint = builder.authorizationEndpoint;
        this.tokenEndpoint = builder.tokenEndpoint;
        this.jwksUri = builder.jwksUri;
        this.registrationEndpoint = builder.registrationEndpoint;
        this.scopesSupported = builder.scopesSupported;
        this.responseTypesSupported = builder.responseTypesSupported;
        this.responseModesSupported = builder.responseModesSupported;
        this.grantTypesSupported = builder.grantTypesSupported;
        this.tokenEndpointAuthMethodsSupported = builder.tokenEndpointAuthMethodsSupported;
        this.tokenEndpointAuthSigningAlgValuesSupported = builder.tokenEndpointAuthSigningAlgValuesSupported;
        this.serviceDocumentation = builder.serviceDocumentation;
        this.uiLocalesSupported = builder.uiLocalesSupported;
        this.opPolicyUri = builder.opPolicyUri;
        this.opTosUri = builder.opTosUri;
        this.revocationEndpoint = builder.revocationEndpoint;
        this.revocationEndpointAuthMethodsSupported = builder.revocationEndpointAuthMethodsSupported;
        this.revocationEndpointAuthSigningAlgValuesSupported = builder.revocationEndpointAuthSigningAlgValuesSupported;
        this.introspectionEndpoint = builder.introspectionEndpoint;
        this.introspectionEndpointAuthMethodsSupported = builder.introspectionEndpointAuthMethodsSupported;
        this.introspectionEndpointAuthSigningAlgValuesSupported = builder.introspectionEndpointAuthSigningAlgValuesSupported;
        this.codeChallengeMethodsSupported = builder.codeChallengeMethodsSupported;
        this.additionalClaims = builder.additionalClaims.isEmpty()
            ? Map.of()
            : Collections.unmodifiableMap(new LinkedHashMap<>(builder.additionalClaims));
    }

    /**
     * A new builder.
     *
     * @return A new builder.
     */
    @NonNull
    public static Builder builder() {
        return new Builder();
    }

    /**
     * A builder initialised with the values of this metadata.
     *
     * @return A builder initialised with the values of this metadata.
     */
    @NonNull
    public Builder toBuilder() {
        Builder builder = new Builder()
            .issuer(issuer)
            .authorizationEndpoint(authorizationEndpoint)
            .tokenEndpoint(tokenEndpoint)
            .jwksUri(jwksUri)
            .registrationEndpoint(registrationEndpoint)
            .scopesSupported(scopesSupported)
            .responseTypesSupported(responseTypesSupported)
            .responseModesSupported(responseModesSupported)
            .grantTypesSupported(grantTypesSupported)
            .tokenEndpointAuthMethodsSupported(tokenEndpointAuthMethodsSupported)
            .tokenEndpointAuthSigningAlgValuesSupported(tokenEndpointAuthSigningAlgValuesSupported)
            .serviceDocumentation(serviceDocumentation)
            .uiLocalesSupported(uiLocalesSupported)
            .opPolicyUri(opPolicyUri)
            .opTosUri(opTosUri)
            .revocationEndpoint(revocationEndpoint)
            .revocationEndpointAuthMethodsSupported(revocationEndpointAuthMethodsSupported)
            .revocationEndpointAuthSigningAlgValuesSupported(revocationEndpointAuthSigningAlgValuesSupported)
            .introspectionEndpoint(introspectionEndpoint)
            .introspectionEndpointAuthMethodsSupported(introspectionEndpointAuthMethodsSupported)
            .introspectionEndpointAuthSigningAlgValuesSupported(introspectionEndpointAuthSigningAlgValuesSupported)
            .codeChallengeMethodsSupported(codeChallengeMethodsSupported);
        builder.additionalClaims.putAll(additionalClaims);
        return builder;
    }

    /**
     * The authorization server's issuer identifier, a URL that uses the https scheme and has no query or fragment components.
     *
     * @return The authorization server's issuer identifier, a URL that uses the https scheme and has no query or fragment components.
     */
    @JsonProperty("issuer")
    @NonNull
    public String getIssuer() {
        return issuer;
    }

    /**
     * URL of the authorization server's authorization endpoint.
     *
     * @return URL of the authorization server's authorization endpoint.
     */
    @JsonProperty("authorization_endpoint")
    @Nullable
    public String getAuthorizationEndpoint() {
        return authorizationEndpoint;
    }

    /**
     * URL of the authorization server's token endpoint.
     *
     * @return URL of the authorization server's token endpoint.
     */
    @JsonProperty("token_endpoint")
    @Nullable
    public String getTokenEndpoint() {
        return tokenEndpoint;
    }

    /**
     * URL of the authorization server's JSON Web Key Set document.
     *
     * @return URL of the authorization server's JSON Web Key Set document.
     */
    @JsonProperty("jwks_uri")
    @Nullable
    public String getJwksUri() {
        return jwksUri;
    }

    /**
     * URL of the authorization server's OAuth 2.0 Dynamic Client Registration endpoint.
     *
     * @return URL of the authorization server's OAuth 2.0 Dynamic Client Registration endpoint.
     */
    @JsonProperty("registration_endpoint")
    @Nullable
    public String getRegistrationEndpoint() {
        return registrationEndpoint;
    }

    /**
     * OAuth 2.0 scope values that this authorization server supports.
     *
     * @return OAuth 2.0 scope values that this authorization server supports.
     */
    @JsonProperty("scopes_supported")
    @Nullable
    public List<String> getScopesSupported() {
        return scopesSupported;
    }

    /**
     * OAuth 2.0 response type values that this authorization server supports.
     *
     * @return OAuth 2.0 response type values that this authorization server supports.
     */
    @JsonProperty("response_types_supported")
    @Nullable
    public List<String> getResponseTypesSupported() {
        return responseTypesSupported;
    }

    /**
     * OAuth 2.0 response mode values that this authorization server supports.
     *
     * @return OAuth 2.0 response mode values that this authorization server supports.
     */
    @JsonProperty("response_modes_supported")
    @Nullable
    public List<String> getResponseModesSupported() {
        return responseModesSupported;
    }

    /**
     * OAuth 2.0 grant type values that this authorization server supports.
     *
     * @return OAuth 2.0 grant type values that this authorization server supports.
     */
    @JsonProperty("grant_types_supported")
    @Nullable
    public List<String> getGrantTypesSupported() {
        return grantTypesSupported;
    }

    /**
     * Client authentication methods supported by the token endpoint.
     *
     * @return Client authentication methods supported by the token endpoint.
     */
    @JsonProperty("token_endpoint_auth_methods_supported")
    @Nullable
    public List<String> getTokenEndpointAuthMethodsSupported() {
        return tokenEndpointAuthMethodsSupported;
    }

    /**
     * JWS signing algorithms supported by the token endpoint for the signature on the JWT used to authenticate the client.
     *
     * @return JWS signing algorithms supported by the token endpoint for the signature on the JWT used to authenticate the client.
     */
    @JsonProperty("token_endpoint_auth_signing_alg_values_supported")
    @Nullable
    public List<String> getTokenEndpointAuthSigningAlgValuesSupported() {
        return tokenEndpointAuthSigningAlgValuesSupported;
    }

    /**
     * URL of a page containing human-readable information that developers might want or need to know when using the authorization server.
     *
     * @return URL of a page containing human-readable information that developers might want or need to know when using the authorization server.
     */
    @JsonProperty("service_documentation")
    @Nullable
    public String getServiceDocumentation() {
        return serviceDocumentation;
    }

    /**
     * Languages and scripts supported for the user interface, represented as BCP 47 language tag values.
     *
     * @return Languages and scripts supported for the user interface, represented as BCP 47 language tag values.
     */
    @JsonProperty("ui_locales_supported")
    @Nullable
    public List<String> getUiLocalesSupported() {
        return uiLocalesSupported;
    }

    /**
     * URL of the authorization server's policy about how a client can use the data provided by the authorization server.
     *
     * @return URL of the authorization server's policy about how a client can use the data provided by the authorization server.
     */
    @JsonProperty("op_policy_uri")
    @Nullable
    public String getOpPolicyUri() {
        return opPolicyUri;
    }

    /**
     * URL of the authorization server's terms of service.
     *
     * @return URL of the authorization server's terms of service.
     */
    @JsonProperty("op_tos_uri")
    @Nullable
    public String getOpTosUri() {
        return opTosUri;
    }

    /**
     * URL of the authorization server's OAuth 2.0 revocation endpoint.
     *
     * @return URL of the authorization server's OAuth 2.0 revocation endpoint.
     */
    @JsonProperty("revocation_endpoint")
    @Nullable
    public String getRevocationEndpoint() {
        return revocationEndpoint;
    }

    /**
     * Client authentication methods supported by the revocation endpoint.
     *
     * @return Client authentication methods supported by the revocation endpoint.
     */
    @JsonProperty("revocation_endpoint_auth_methods_supported")
    @Nullable
    public List<String> getRevocationEndpointAuthMethodsSupported() {
        return revocationEndpointAuthMethodsSupported;
    }

    /**
     * JWS signing algorithms supported by the revocation endpoint for the signature on the JWT used to authenticate the client.
     *
     * @return JWS signing algorithms supported by the revocation endpoint for the signature on the JWT used to authenticate the client.
     */
    @JsonProperty("revocation_endpoint_auth_signing_alg_values_supported")
    @Nullable
    public List<String> getRevocationEndpointAuthSigningAlgValuesSupported() {
        return revocationEndpointAuthSigningAlgValuesSupported;
    }

    /**
     * URL of the authorization server's OAuth 2.0 introspection endpoint.
     *
     * @return URL of the authorization server's OAuth 2.0 introspection endpoint.
     */
    @JsonProperty("introspection_endpoint")
    @Nullable
    public String getIntrospectionEndpoint() {
        return introspectionEndpoint;
    }

    /**
     * Client authentication methods supported by the introspection endpoint.
     *
     * @return Client authentication methods supported by the introspection endpoint.
     */
    @JsonProperty("introspection_endpoint_auth_methods_supported")
    @Nullable
    public List<String> getIntrospectionEndpointAuthMethodsSupported() {
        return introspectionEndpointAuthMethodsSupported;
    }

    /**
     * JWS signing algorithms supported by the introspection endpoint for the signature on the JWT used to authenticate the client.
     *
     * @return JWS signing algorithms supported by the introspection endpoint for the signature on the JWT used to authenticate the client.
     */
    @JsonProperty("introspection_endpoint_auth_signing_alg_values_supported")
    @Nullable
    public List<String> getIntrospectionEndpointAuthSigningAlgValuesSupported() {
        return introspectionEndpointAuthSigningAlgValuesSupported;
    }

    /**
     * Proof Key for Code Exchange (PKCE) code challenge methods supported by this authorization server.
     *
     * @return Proof Key for Code Exchange (PKCE) code challenge methods supported by this authorization server.
     */
    @JsonProperty("code_challenge_methods_supported")
    @Nullable
    public List<String> getCodeChallengeMethodsSupported() {
        return codeChallengeMethodsSupported;
    }

    /**
     * Claims which are not modelled by this class. The map is not modifiable.
     *
     * @return Claims which are not modelled by this class. The map is not modifiable.
     */
    @JsonAnyGetter
    @NonNull
    public Map<String, Object> getAdditionalClaims() {
        return additionalClaims;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof AuthorizationServerMetadata that)) {
            return false;
        }
        return Objects.equals(issuer, that.issuer)
            && Objects.equals(authorizationEndpoint, that.authorizationEndpoint)
            && Objects.equals(tokenEndpoint, that.tokenEndpoint)
            && Objects.equals(jwksUri, that.jwksUri)
            && Objects.equals(registrationEndpoint, that.registrationEndpoint)
            && Objects.equals(scopesSupported, that.scopesSupported)
            && Objects.equals(responseTypesSupported, that.responseTypesSupported)
            && Objects.equals(responseModesSupported, that.responseModesSupported)
            && Objects.equals(grantTypesSupported, that.grantTypesSupported)
            && Objects.equals(tokenEndpointAuthMethodsSupported, that.tokenEndpointAuthMethodsSupported)
            && Objects.equals(tokenEndpointAuthSigningAlgValuesSupported, that.tokenEndpointAuthSigningAlgValuesSupported)
            && Objects.equals(serviceDocumentation, that.serviceDocumentation)
            && Objects.equals(uiLocalesSupported, that.uiLocalesSupported)
            && Objects.equals(opPolicyUri, that.opPolicyUri)
            && Objects.equals(opTosUri, that.opTosUri)
            && Objects.equals(revocationEndpoint, that.revocationEndpoint)
            && Objects.equals(revocationEndpointAuthMethodsSupported, that.revocationEndpointAuthMethodsSupported)
            && Objects.equals(revocationEndpointAuthSigningAlgValuesSupported, that.revocationEndpointAuthSigningAlgValuesSupported)
            && Objects.equals(introspectionEndpoint, that.introspectionEndpoint)
            && Objects.equals(introspectionEndpointAuthMethodsSupported, that.introspectionEndpointAuthMethodsSupported)
            && Objects.equals(introspectionEndpointAuthSigningAlgValuesSupported, that.introspectionEndpointAuthSigningAlgValuesSupported)
            && Objects.equals(codeChallengeMethodsSupported, that.codeChallengeMethodsSupported)
            && Objects.equals(additionalClaims, that.additionalClaims);
    }

    @Override
    public int hashCode() {
        return Objects.hash(issuer,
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
            additionalClaims);
    }

    @Override
    public String toString() {
        return "AuthorizationServerMetadata{"
            + "issuer=" + issuer
            + ", authorization_endpoint=" + authorizationEndpoint
            + ", token_endpoint=" + tokenEndpoint
            + ", jwks_uri=" + jwksUri
            + ", registration_endpoint=" + registrationEndpoint
            + ", scopes_supported=" + scopesSupported
            + ", response_types_supported=" + responseTypesSupported
            + ", response_modes_supported=" + responseModesSupported
            + ", grant_types_supported=" + grantTypesSupported
            + ", token_endpoint_auth_methods_supported=" + tokenEndpointAuthMethodsSupported
            + ", token_endpoint_auth_signing_alg_values_supported=" + tokenEndpointAuthSigningAlgValuesSupported
            + ", service_documentation=" + serviceDocumentation
            + ", ui_locales_supported=" + uiLocalesSupported
            + ", op_policy_uri=" + opPolicyUri
            + ", op_tos_uri=" + opTosUri
            + ", revocation_endpoint=" + revocationEndpoint
            + ", revocation_endpoint_auth_methods_supported=" + revocationEndpointAuthMethodsSupported
            + ", revocation_endpoint_auth_signing_alg_values_supported=" + revocationEndpointAuthSigningAlgValuesSupported
            + ", introspection_endpoint=" + introspectionEndpoint
            + ", introspection_endpoint_auth_methods_supported=" + introspectionEndpointAuthMethodsSupported
            + ", introspection_endpoint_auth_signing_alg_values_supported=" + introspectionEndpointAuthSigningAlgValuesSupported
            + ", code_challenge_methods_supported=" + codeChallengeMethodsSupported
            + ", additionalClaims=" + additionalClaims
            + "}";
    }

    /**
     * Builder of {@link AuthorizationServerMetadata}. Empty lists and blank strings are treated as absent values,
     * so the getters of the builder return {@code null}, never an empty list or a blank string.
     */
    public static final class Builder {
        @Nullable
        private String issuer;
        @Nullable
        private String authorizationEndpoint;
        @Nullable
        private String tokenEndpoint;
        @Nullable
        private String jwksUri;
        @Nullable
        private String registrationEndpoint;
        @Nullable
        private List<String> scopesSupported;
        @Nullable
        private List<String> responseTypesSupported;
        @Nullable
        private List<String> responseModesSupported;
        @Nullable
        private List<String> grantTypesSupported;
        @Nullable
        private List<String> tokenEndpointAuthMethodsSupported;
        @Nullable
        private List<String> tokenEndpointAuthSigningAlgValuesSupported;
        @Nullable
        private String serviceDocumentation;
        @Nullable
        private List<String> uiLocalesSupported;
        @Nullable
        private String opPolicyUri;
        @Nullable
        private String opTosUri;
        @Nullable
        private String revocationEndpoint;
        @Nullable
        private List<String> revocationEndpointAuthMethodsSupported;
        @Nullable
        private List<String> revocationEndpointAuthSigningAlgValuesSupported;
        @Nullable
        private String introspectionEndpoint;
        @Nullable
        private List<String> introspectionEndpointAuthMethodsSupported;
        @Nullable
        private List<String> introspectionEndpointAuthSigningAlgValuesSupported;
        @Nullable
        private List<String> codeChallengeMethodsSupported;
        @NonNull
        private final Map<String, Object> additionalClaims = new LinkedHashMap<>();

        private Builder() {
        }

        /**
         * Sets the issuer. A null or blank value unsets it.
         *
         * @param issuer The authorization server's issuer identifier, a URL that uses the https scheme and has no query or fragment components.
         * @return This builder
         */
        @NonNull
        public Builder issuer(@Nullable String issuer) {
            this.issuer = blankToNull(issuer);
            return this;
        }

        /**
         * The authorization server's issuer identifier, a URL that uses the https scheme and has no query or fragment components.
         *
         * @return The authorization server's issuer identifier, a URL that uses the https scheme and has no query or fragment components.
         */
        @Nullable
        public String getIssuer() {
            return issuer;
        }

        /**
         * Sets the authorization endpoint. A null or blank value unsets it.
         *
         * @param authorizationEndpoint URL of the authorization server's authorization endpoint.
         * @return This builder
         */
        @NonNull
        public Builder authorizationEndpoint(@Nullable String authorizationEndpoint) {
            this.authorizationEndpoint = blankToNull(authorizationEndpoint);
            return this;
        }

        /**
         * URL of the authorization server's authorization endpoint.
         *
         * @return URL of the authorization server's authorization endpoint.
         */
        @Nullable
        public String getAuthorizationEndpoint() {
            return authorizationEndpoint;
        }

        /**
         * Sets the token endpoint. A null or blank value unsets it.
         *
         * @param tokenEndpoint URL of the authorization server's token endpoint.
         * @return This builder
         */
        @NonNull
        public Builder tokenEndpoint(@Nullable String tokenEndpoint) {
            this.tokenEndpoint = blankToNull(tokenEndpoint);
            return this;
        }

        /**
         * URL of the authorization server's token endpoint.
         *
         * @return URL of the authorization server's token endpoint.
         */
        @Nullable
        public String getTokenEndpoint() {
            return tokenEndpoint;
        }

        /**
         * Sets the JWKS URI. A null or blank value unsets it.
         *
         * @param jwksUri URL of the authorization server's JSON Web Key Set document.
         * @return This builder
         */
        @NonNull
        public Builder jwksUri(@Nullable String jwksUri) {
            this.jwksUri = blankToNull(jwksUri);
            return this;
        }

        /**
         * URL of the authorization server's JSON Web Key Set document.
         *
         * @return URL of the authorization server's JSON Web Key Set document.
         */
        @Nullable
        public String getJwksUri() {
            return jwksUri;
        }

        /**
         * Sets the registration endpoint. A null or blank value unsets it.
         *
         * @param registrationEndpoint URL of the authorization server's OAuth 2.0 Dynamic Client Registration endpoint.
         * @return This builder
         */
        @NonNull
        public Builder registrationEndpoint(@Nullable String registrationEndpoint) {
            this.registrationEndpoint = blankToNull(registrationEndpoint);
            return this;
        }

        /**
         * URL of the authorization server's OAuth 2.0 Dynamic Client Registration endpoint.
         *
         * @return URL of the authorization server's OAuth 2.0 Dynamic Client Registration endpoint.
         */
        @Nullable
        public String getRegistrationEndpoint() {
            return registrationEndpoint;
        }

        /**
         * Sets the scopes supported. A null or empty list unsets it.
         *
         * @param scopesSupported OAuth 2.0 scope values that this authorization server supports.
         * @return This builder
         */
        @NonNull
        public Builder scopesSupported(@Nullable List<String> scopesSupported) {
            this.scopesSupported = emptyToNull(scopesSupported);
            return this;
        }

        /**
         * OAuth 2.0 scope values that this authorization server supports.
         *
         * @return OAuth 2.0 scope values that this authorization server supports.
         */
        @Nullable
        public List<String> getScopesSupported() {
            return scopesSupported;
        }

        /**
         * Sets the response types supported. A null or empty list unsets it.
         *
         * @param responseTypesSupported OAuth 2.0 response type values that this authorization server supports.
         * @return This builder
         */
        @NonNull
        public Builder responseTypesSupported(@Nullable List<String> responseTypesSupported) {
            this.responseTypesSupported = emptyToNull(responseTypesSupported);
            return this;
        }

        /**
         * OAuth 2.0 response type values that this authorization server supports.
         *
         * @return OAuth 2.0 response type values that this authorization server supports.
         */
        @Nullable
        public List<String> getResponseTypesSupported() {
            return responseTypesSupported;
        }

        /**
         * Sets the response modes supported. A null or empty list unsets it.
         *
         * @param responseModesSupported OAuth 2.0 response mode values that this authorization server supports.
         * @return This builder
         */
        @NonNull
        public Builder responseModesSupported(@Nullable List<String> responseModesSupported) {
            this.responseModesSupported = emptyToNull(responseModesSupported);
            return this;
        }

        /**
         * OAuth 2.0 response mode values that this authorization server supports.
         *
         * @return OAuth 2.0 response mode values that this authorization server supports.
         */
        @Nullable
        public List<String> getResponseModesSupported() {
            return responseModesSupported;
        }

        /**
         * Sets the grant types supported. A null or empty list unsets it.
         *
         * @param grantTypesSupported OAuth 2.0 grant type values that this authorization server supports.
         * @return This builder
         */
        @NonNull
        public Builder grantTypesSupported(@Nullable List<String> grantTypesSupported) {
            this.grantTypesSupported = emptyToNull(grantTypesSupported);
            return this;
        }

        /**
         * OAuth 2.0 grant type values that this authorization server supports.
         *
         * @return OAuth 2.0 grant type values that this authorization server supports.
         */
        @Nullable
        public List<String> getGrantTypesSupported() {
            return grantTypesSupported;
        }

        /**
         * Sets the token endpoint auth methods supported. A null or empty list unsets it.
         *
         * @param tokenEndpointAuthMethodsSupported Client authentication methods supported by the token endpoint.
         * @return This builder
         */
        @NonNull
        public Builder tokenEndpointAuthMethodsSupported(@Nullable List<String> tokenEndpointAuthMethodsSupported) {
            this.tokenEndpointAuthMethodsSupported = emptyToNull(tokenEndpointAuthMethodsSupported);
            return this;
        }

        /**
         * Client authentication methods supported by the token endpoint.
         *
         * @return Client authentication methods supported by the token endpoint.
         */
        @Nullable
        public List<String> getTokenEndpointAuthMethodsSupported() {
            return tokenEndpointAuthMethodsSupported;
        }

        /**
         * Sets the token endpoint auth signing alg values supported. A null or empty list unsets it.
         *
         * @param tokenEndpointAuthSigningAlgValuesSupported JWS signing algorithms supported by the token endpoint for the signature on the JWT used to authenticate the client.
         * @return This builder
         */
        @NonNull
        public Builder tokenEndpointAuthSigningAlgValuesSupported(@Nullable List<String> tokenEndpointAuthSigningAlgValuesSupported) {
            this.tokenEndpointAuthSigningAlgValuesSupported = emptyToNull(tokenEndpointAuthSigningAlgValuesSupported);
            return this;
        }

        /**
         * JWS signing algorithms supported by the token endpoint for the signature on the JWT used to authenticate the client.
         *
         * @return JWS signing algorithms supported by the token endpoint for the signature on the JWT used to authenticate the client.
         */
        @Nullable
        public List<String> getTokenEndpointAuthSigningAlgValuesSupported() {
            return tokenEndpointAuthSigningAlgValuesSupported;
        }

        /**
         * Sets the service documentation. A null or blank value unsets it.
         *
         * @param serviceDocumentation URL of a page containing human-readable information that developers might want or need to know when using the authorization server.
         * @return This builder
         */
        @NonNull
        public Builder serviceDocumentation(@Nullable String serviceDocumentation) {
            this.serviceDocumentation = blankToNull(serviceDocumentation);
            return this;
        }

        /**
         * URL of a page containing human-readable information that developers might want or need to know when using the authorization server.
         *
         * @return URL of a page containing human-readable information that developers might want or need to know when using the authorization server.
         */
        @Nullable
        public String getServiceDocumentation() {
            return serviceDocumentation;
        }

        /**
         * Sets the UI locales supported. A null or empty list unsets it.
         *
         * @param uiLocalesSupported Languages and scripts supported for the user interface, represented as BCP 47 language tag values.
         * @return This builder
         */
        @NonNull
        public Builder uiLocalesSupported(@Nullable List<String> uiLocalesSupported) {
            this.uiLocalesSupported = emptyToNull(uiLocalesSupported);
            return this;
        }

        /**
         * Languages and scripts supported for the user interface, represented as BCP 47 language tag values.
         *
         * @return Languages and scripts supported for the user interface, represented as BCP 47 language tag values.
         */
        @Nullable
        public List<String> getUiLocalesSupported() {
            return uiLocalesSupported;
        }

        /**
         * Sets the OP policy URI. A null or blank value unsets it.
         *
         * @param opPolicyUri URL of the authorization server's policy about how a client can use the data provided by the authorization server.
         * @return This builder
         */
        @NonNull
        public Builder opPolicyUri(@Nullable String opPolicyUri) {
            this.opPolicyUri = blankToNull(opPolicyUri);
            return this;
        }

        /**
         * URL of the authorization server's policy about how a client can use the data provided by the authorization server.
         *
         * @return URL of the authorization server's policy about how a client can use the data provided by the authorization server.
         */
        @Nullable
        public String getOpPolicyUri() {
            return opPolicyUri;
        }

        /**
         * Sets the OP terms of service URI. A null or blank value unsets it.
         *
         * @param opTosUri URL of the authorization server's terms of service.
         * @return This builder
         */
        @NonNull
        public Builder opTosUri(@Nullable String opTosUri) {
            this.opTosUri = blankToNull(opTosUri);
            return this;
        }

        /**
         * URL of the authorization server's terms of service.
         *
         * @return URL of the authorization server's terms of service.
         */
        @Nullable
        public String getOpTosUri() {
            return opTosUri;
        }

        /**
         * Sets the revocation endpoint. A null or blank value unsets it.
         *
         * @param revocationEndpoint URL of the authorization server's OAuth 2.0 revocation endpoint.
         * @return This builder
         */
        @NonNull
        public Builder revocationEndpoint(@Nullable String revocationEndpoint) {
            this.revocationEndpoint = blankToNull(revocationEndpoint);
            return this;
        }

        /**
         * URL of the authorization server's OAuth 2.0 revocation endpoint.
         *
         * @return URL of the authorization server's OAuth 2.0 revocation endpoint.
         */
        @Nullable
        public String getRevocationEndpoint() {
            return revocationEndpoint;
        }

        /**
         * Sets the revocation endpoint auth methods supported. A null or empty list unsets it.
         *
         * @param revocationEndpointAuthMethodsSupported Client authentication methods supported by the revocation endpoint.
         * @return This builder
         */
        @NonNull
        public Builder revocationEndpointAuthMethodsSupported(@Nullable List<String> revocationEndpointAuthMethodsSupported) {
            this.revocationEndpointAuthMethodsSupported = emptyToNull(revocationEndpointAuthMethodsSupported);
            return this;
        }

        /**
         * Client authentication methods supported by the revocation endpoint.
         *
         * @return Client authentication methods supported by the revocation endpoint.
         */
        @Nullable
        public List<String> getRevocationEndpointAuthMethodsSupported() {
            return revocationEndpointAuthMethodsSupported;
        }

        /**
         * Sets the revocation endpoint auth signing alg values supported. A null or empty list unsets it.
         *
         * @param revocationEndpointAuthSigningAlgValuesSupported JWS signing algorithms supported by the revocation endpoint for the signature on the JWT used to authenticate the client.
         * @return This builder
         */
        @NonNull
        public Builder revocationEndpointAuthSigningAlgValuesSupported(@Nullable List<String> revocationEndpointAuthSigningAlgValuesSupported) {
            this.revocationEndpointAuthSigningAlgValuesSupported = emptyToNull(revocationEndpointAuthSigningAlgValuesSupported);
            return this;
        }

        /**
         * JWS signing algorithms supported by the revocation endpoint for the signature on the JWT used to authenticate the client.
         *
         * @return JWS signing algorithms supported by the revocation endpoint for the signature on the JWT used to authenticate the client.
         */
        @Nullable
        public List<String> getRevocationEndpointAuthSigningAlgValuesSupported() {
            return revocationEndpointAuthSigningAlgValuesSupported;
        }

        /**
         * Sets the introspection endpoint. A null or blank value unsets it.
         *
         * @param introspectionEndpoint URL of the authorization server's OAuth 2.0 introspection endpoint.
         * @return This builder
         */
        @NonNull
        public Builder introspectionEndpoint(@Nullable String introspectionEndpoint) {
            this.introspectionEndpoint = blankToNull(introspectionEndpoint);
            return this;
        }

        /**
         * URL of the authorization server's OAuth 2.0 introspection endpoint.
         *
         * @return URL of the authorization server's OAuth 2.0 introspection endpoint.
         */
        @Nullable
        public String getIntrospectionEndpoint() {
            return introspectionEndpoint;
        }

        /**
         * Sets the introspection endpoint auth methods supported. A null or empty list unsets it.
         *
         * @param introspectionEndpointAuthMethodsSupported Client authentication methods supported by the introspection endpoint.
         * @return This builder
         */
        @NonNull
        public Builder introspectionEndpointAuthMethodsSupported(@Nullable List<String> introspectionEndpointAuthMethodsSupported) {
            this.introspectionEndpointAuthMethodsSupported = emptyToNull(introspectionEndpointAuthMethodsSupported);
            return this;
        }

        /**
         * Client authentication methods supported by the introspection endpoint.
         *
         * @return Client authentication methods supported by the introspection endpoint.
         */
        @Nullable
        public List<String> getIntrospectionEndpointAuthMethodsSupported() {
            return introspectionEndpointAuthMethodsSupported;
        }

        /**
         * Sets the introspection endpoint auth signing alg values supported. A null or empty list unsets it.
         *
         * @param introspectionEndpointAuthSigningAlgValuesSupported JWS signing algorithms supported by the introspection endpoint for the signature on the JWT used to authenticate the client.
         * @return This builder
         */
        @NonNull
        public Builder introspectionEndpointAuthSigningAlgValuesSupported(@Nullable List<String> introspectionEndpointAuthSigningAlgValuesSupported) {
            this.introspectionEndpointAuthSigningAlgValuesSupported = emptyToNull(introspectionEndpointAuthSigningAlgValuesSupported);
            return this;
        }

        /**
         * JWS signing algorithms supported by the introspection endpoint for the signature on the JWT used to authenticate the client.
         *
         * @return JWS signing algorithms supported by the introspection endpoint for the signature on the JWT used to authenticate the client.
         */
        @Nullable
        public List<String> getIntrospectionEndpointAuthSigningAlgValuesSupported() {
            return introspectionEndpointAuthSigningAlgValuesSupported;
        }

        /**
         * Sets the code challenge methods supported. A null or empty list unsets it.
         *
         * @param codeChallengeMethodsSupported Proof Key for Code Exchange (PKCE) code challenge methods supported by this authorization server.
         * @return This builder
         */
        @NonNull
        public Builder codeChallengeMethodsSupported(@Nullable List<String> codeChallengeMethodsSupported) {
            this.codeChallengeMethodsSupported = emptyToNull(codeChallengeMethodsSupported);
            return this;
        }

        /**
         * Proof Key for Code Exchange (PKCE) code challenge methods supported by this authorization server.
         *
         * @return Proof Key for Code Exchange (PKCE) code challenge methods supported by this authorization server.
         */
        @Nullable
        public List<String> getCodeChallengeMethodsSupported() {
            return codeChallengeMethodsSupported;
        }

        /**
         * Adds a claim which is not modelled by {@link AuthorizationServerMetadata}, for example {@code signed_metadata}.
         * A {@code null} or empty value (a blank string, an empty collection, an empty map or an empty array) removes the claim,
         * so that the document never contains empty values.
         * @param name The claim name
         * @param value The claim value
         * @return This builder
         * @throws IllegalArgumentException if the name is a claim modelled by {@link AuthorizationServerMetadata}
         */
        @NonNull
        public Builder additionalClaim(@NonNull String name, @Nullable Object value) {
            Objects.requireNonNull(name, "name must not be null");
            if (STANDARD_CLAIMS.contains(name)) {
                throw new IllegalArgumentException("Claim " + name + " is modelled by AuthorizationServerMetadata, use its builder method instead");
            }
            if (isEmpty(value)) {
                additionalClaims.remove(name);
            } else {
                additionalClaims.put(name, value);
            }
            return this;
        }

        /**
         * Claims which are not modelled by {@link AuthorizationServerMetadata}. The map is not modifiable.
         *
         * @return Claims which are not modelled by {@link AuthorizationServerMetadata}. The map is not modifiable.
         */
        @NonNull
        public Map<String, Object> getAdditionalClaims() {
            return Collections.unmodifiableMap(additionalClaims);
        }

        /**
         * The Authorization Server Metadata
         *
         * @return The Authorization Server Metadata
         * @throws NullPointerException if the issuer is not set
         */
        @NonNull
        public AuthorizationServerMetadata build() {
            Objects.requireNonNull(issuer, "issuer must not be null");
            return new AuthorizationServerMetadata(this);
        }

        private static boolean isEmpty(@Nullable Object value) {
            return switch (value) {
                case null -> true;
                case CharSequence text -> !StringUtils.hasText(text);
                case Collection<?> collection -> collection.isEmpty();
                case Map<?, ?> map -> map.isEmpty();
                case Object[] array -> array.length == 0;
                default -> false;
            };
        }

        @Nullable
        private static String blankToNull(@Nullable String value) {
            return StringUtils.hasText(value) ? value : null;
        }

        @Nullable
        private static List<String> emptyToNull(@Nullable List<String> values) {
            return CollectionUtils.isEmpty(values) ? null : List.copyOf(values);
        }
    }
}
