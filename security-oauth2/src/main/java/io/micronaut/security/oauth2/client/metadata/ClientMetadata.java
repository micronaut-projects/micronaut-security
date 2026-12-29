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
package io.micronaut.security.oauth2.client.metadata;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.micronaut.core.annotation.Experimental;
import io.micronaut.serde.annotation.Serdeable;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Map;

/**
 * Client Metadata as defined in RFC 7591, OAuth 2.0 Dynamic Client Registration Protocol, plus the {@code client_id}
 * property that a client metadata document published at the client identifier URL contains, and the
 * authentication methods and signing algorithms defined by OpenID Connect.
 * All fields are optional. Serialization omits null fields and preserves empty arrays, since an omitted field may have a default.
 * The elements of the arrays and the values of the JWK Set may be {@code null}, as they may be in the JSON document.
 * Properties it does not model are ignored when it is read, whatever {@code micronaut.serde.deserialization.ignore-unknown}
 * is set to: extension properties, and the language-tagged values of RFC 7591 Section 2.2, such as {@code client_name#fr},
 * which are dropped. {@code clientName} and the other human-readable fields are the values without a language tag.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7591#section-2">RFC 7591 Section 2. Client Metadata</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7591#section-2.2">RFC 7591 Section 2.2. Human-Readable Client Metadata</a>
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03">OAuth Client ID Metadata Document, draft 03</a>
 * @see <a href="https://openid.net/specs/openid-connect-rp-metadata-choices-1_0.html#section-2">OpenID Connect Relying Party Metadata Choices 1.0, Section 2</a>
 * @see <a href="https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata">OpenID Connect Dynamic Client Registration 1.0, Section 2</a>
 * @param clientId The client identifier. In a client metadata document it is the URL the document is published at, as defined by the OAuth Client ID Metadata Document draft. It is not one of the RFC 7591 Section 2 fields.
 * @param redirectUris Array of redirection URI strings for use in redirect-based flows such as the authorization code and implicit flows.
 * @param tokenEndpointAuthMethod String indicator of the requested authentication method for the token endpoint. For example {@code none}, {@code private_key_jwt}, {@code client_secret_post} or {@code client_secret_basic}. RFC 7591 defaults it to {@code client_secret_basic} when omitted. That default must not be applied to a client metadata document, which must not use a method based on a shared secret: when the document has neither this property nor {@code token_endpoint_auth_methods_supported}, the method is {@code none} (Sections 4.1 and 5 of the OAuth Client ID Metadata Document draft).
 * @param tokenEndpointAuthMethodsSupported Array of the authentication methods for the token endpoint that the client supports, as defined by OpenID Connect RP Metadata Choices. Section 5 of the OAuth Client ID Metadata Document draft recommends it over {@code token_endpoint_auth_method}, which must be one of these methods when both are present. It is not one of the RFC 7591 Section 2 fields.
 * @param tokenEndpointAuthSigningAlg JWS {@code alg} algorithm that must be used for signing the JWT used to authenticate the client at the token endpoint with the {@code private_key_jwt} and {@code client_secret_jwt} methods, as defined in Section 2 of OpenID Connect Dynamic Client Registration 1.0. Token requests authenticated with a JWT signed with another algorithm must be rejected. If omitted, any algorithm supported by the authorization server and the client may be used.
 * @param tokenEndpointAuthSigningAlgValuesSupported JWS algorithms the client supports for signing client authentication JWTs. When both properties are present, this list must include {@code token_endpoint_auth_signing_alg}.
 * @param grantTypes Array of OAuth 2.0 grant type strings that the client can use at the token endpoint. If omitted, the default is that the client will use only the {@code authorization_code} grant type.
 * @param responseTypes Array of the OAuth 2.0 response type strings that the client can use at the authorization endpoint. If omitted, the default is that the client will use only the {@code code} response type.
 * @param clientName Human-readable string name of the client to be presented to the end-user during authorization.
 * @param clientUri URL string of a web page providing information about the client.
 * @param logoUri URL string that references a logo for the client.
 * @param scope String containing a space-separated list of scope values that the client can use when requesting access tokens.
 * @param contacts Array of strings representing ways to contact people responsible for this client, typically email addresses.
 * @param tosUri URL string that points to a human-readable terms of service document for the client.
 * @param policyUri URL string that points to a human-readable privacy policy document.
 * @param jwksUri URL string referencing the client's JSON Web Key (JWK) Set document, which contains the client's public keys. It must not be present together with {@code jwks}.
 * @param jwks Client's JSON Web Key Set document value, which contains the client's public keys. It must not be present together with {@code jwks_uri}.
 * @param softwareId A unique identifier string assigned by the client developer or software publisher used by registration endpoints to identify the client software to be dynamically registered.
 * @param softwareVersion A version identifier string for the client software identified by {@code software_id}.
 * @param softwareStatement A software statement, a signed JWT that asserts client metadata values (RFC 7591, Section 2.3), as it appears in the document. It is not verified or decoded: verify its signature and issuer before trusting it, and apply the restrictions of Section 4.1 of the OAuth Client ID Metadata Document draft, such as no shared secret, to its claims (Section 4.3).
 * @since 5.6.0
 */
@Serdeable
@Experimental
@JsonIgnoreProperties(ignoreUnknown = true)
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ClientMetadata(
    @JsonProperty("client_id")
    @Nullable
    String clientId,

    @JsonProperty("redirect_uris")
    @Nullable
    List<@Nullable String> redirectUris,

    @JsonProperty("token_endpoint_auth_method")
    @Nullable
    String tokenEndpointAuthMethod,

    @JsonProperty("token_endpoint_auth_methods_supported")
    @Nullable
    List<@Nullable String> tokenEndpointAuthMethodsSupported,

    @JsonProperty("token_endpoint_auth_signing_alg")
    @Nullable
    String tokenEndpointAuthSigningAlg,

    @JsonProperty("token_endpoint_auth_signing_alg_values_supported")
    @Nullable
    List<@Nullable String> tokenEndpointAuthSigningAlgValuesSupported,

    @JsonProperty("grant_types")
    @Nullable
    List<@Nullable String> grantTypes,

    @JsonProperty("response_types")
    @Nullable
    List<@Nullable String> responseTypes,

    @JsonProperty("client_name")
    @Nullable
    String clientName,

    @JsonProperty("client_uri")
    @Nullable
    String clientUri,

    @JsonProperty("logo_uri")
    @Nullable
    String logoUri,

    @Nullable
    String scope,

    @Nullable
    List<@Nullable String> contacts,

    @JsonProperty("tos_uri")
    @Nullable
    String tosUri,

    @JsonProperty("policy_uri")
    @Nullable
    String policyUri,

    @JsonProperty("jwks_uri")
    @Nullable
    String jwksUri,

    @Nullable
    Map<String, @Nullable Object> jwks,

    @JsonProperty("software_id")
    @Nullable
    String softwareId,

    @JsonProperty("software_version")
    @Nullable
    String softwareVersion,

    @JsonProperty("software_statement")
    @Nullable
    String softwareStatement
) {
    /**
     * Creates metadata without an advertised list of signing algorithms.
     *
     * @param clientId See {@link #clientId()}.
     * @param redirectUris See {@link #redirectUris()}.
     * @param tokenEndpointAuthMethod See {@link #tokenEndpointAuthMethod()}.
     * @param tokenEndpointAuthMethodsSupported See {@link #tokenEndpointAuthMethodsSupported()}.
     * @param tokenEndpointAuthSigningAlg See {@link #tokenEndpointAuthSigningAlg()}.
     * @param grantTypes See {@link #grantTypes()}.
     * @param responseTypes See {@link #responseTypes()}.
     * @param clientName See {@link #clientName()}.
     * @param clientUri See {@link #clientUri()}.
     * @param logoUri See {@link #logoUri()}.
     * @param scope See {@link #scope()}.
     * @param contacts See {@link #contacts()}.
     * @param tosUri See {@link #tosUri()}.
     * @param policyUri See {@link #policyUri()}.
     * @param jwksUri See {@link #jwksUri()}.
     * @param jwks See {@link #jwks()}.
     * @param softwareId See {@link #softwareId()}.
     * @param softwareVersion See {@link #softwareVersion()}.
     * @param softwareStatement See {@link #softwareStatement()}.
     * @since 5.6.0
     */
    @SuppressWarnings("ParameterNumber") // Retain the constructor signature from before signing choices were exposed.
    public ClientMetadata(@Nullable String clientId,
                          @Nullable List<@Nullable String> redirectUris,
                          @Nullable String tokenEndpointAuthMethod,
                          @Nullable List<@Nullable String> tokenEndpointAuthMethodsSupported,
                          @Nullable String tokenEndpointAuthSigningAlg,
                          @Nullable List<@Nullable String> grantTypes,
                          @Nullable List<@Nullable String> responseTypes,
                          @Nullable String clientName,
                          @Nullable String clientUri,
                          @Nullable String logoUri,
                          @Nullable String scope,
                          @Nullable List<@Nullable String> contacts,
                          @Nullable String tosUri,
                          @Nullable String policyUri,
                          @Nullable String jwksUri,
                          @Nullable Map<String, @Nullable Object> jwks,
                          @Nullable String softwareId,
                          @Nullable String softwareVersion,
                          @Nullable String softwareStatement) {
        this(clientId, redirectUris, tokenEndpointAuthMethod, tokenEndpointAuthMethodsSupported, tokenEndpointAuthSigningAlg,
            null, grantTypes, responseTypes, clientName, clientUri, logoUri, scope, contacts, tosUri, policyUri, jwksUri,
            jwks, softwareId, softwareVersion, softwareStatement);
    }

    /**
     * Creates a new builder.
     *
     * @return A builder instance.
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builder for {@link ClientMetadata}. Every property is optional.
     */
    public static final class Builder {
        private @Nullable String clientId;
        private @Nullable List<@Nullable String> redirectUris;
        private @Nullable String tokenEndpointAuthMethod;
        private @Nullable List<@Nullable String> tokenEndpointAuthMethodsSupported;
        private @Nullable String tokenEndpointAuthSigningAlg;
        private @Nullable List<@Nullable String> tokenEndpointAuthSigningAlgValuesSupported;
        private @Nullable List<@Nullable String> grantTypes;
        private @Nullable List<@Nullable String> responseTypes;
        private @Nullable String clientName;
        private @Nullable String clientUri;
        private @Nullable String logoUri;
        private @Nullable String scope;
        private @Nullable List<@Nullable String> contacts;
        private @Nullable String tosUri;
        private @Nullable String policyUri;
        private @Nullable String jwksUri;
        private @Nullable Map<String, @Nullable Object> jwks;
        private @Nullable String softwareId;
        private @Nullable String softwareVersion;
        private @Nullable String softwareStatement;

        private Builder() {
        }

        /**
         * @param clientId See {@link ClientMetadata#clientId()}.
         * @return The builder
         */
        public Builder clientId(@Nullable String clientId) {
            this.clientId = clientId;
            return this;
        }

        /**
         * @param redirectUris See {@link ClientMetadata#redirectUris()}.
         * @return The builder
         */
        public Builder redirectUris(@Nullable List<@Nullable String> redirectUris) {
            this.redirectUris = redirectUris;
            return this;
        }

        /**
         * @param tokenEndpointAuthMethod See {@link ClientMetadata#tokenEndpointAuthMethod()}.
         * @return The builder
         */
        public Builder tokenEndpointAuthMethod(@Nullable String tokenEndpointAuthMethod) {
            this.tokenEndpointAuthMethod = tokenEndpointAuthMethod;
            return this;
        }

        /**
         * @param tokenEndpointAuthMethodsSupported See {@link ClientMetadata#tokenEndpointAuthMethodsSupported()}.
         * @return The builder
         */
        public Builder tokenEndpointAuthMethodsSupported(@Nullable List<@Nullable String> tokenEndpointAuthMethodsSupported) {
            this.tokenEndpointAuthMethodsSupported = tokenEndpointAuthMethodsSupported;
            return this;
        }

        /**
         * @param tokenEndpointAuthSigningAlg See {@link ClientMetadata#tokenEndpointAuthSigningAlg()}.
         * @return The builder
         */
        public Builder tokenEndpointAuthSigningAlg(@Nullable String tokenEndpointAuthSigningAlg) {
            this.tokenEndpointAuthSigningAlg = tokenEndpointAuthSigningAlg;
            return this;
        }

        /**
         * @param values See {@link ClientMetadata#tokenEndpointAuthSigningAlgValuesSupported()}.
         * @return The builder
         * @since 5.6.0
         */
        public Builder tokenEndpointAuthSigningAlgValuesSupported(@Nullable List<@Nullable String> values) {
            this.tokenEndpointAuthSigningAlgValuesSupported = values;
            return this;
        }

        /**
         * @param grantTypes See {@link ClientMetadata#grantTypes()}.
         * @return The builder
         */
        public Builder grantTypes(@Nullable List<@Nullable String> grantTypes) {
            this.grantTypes = grantTypes;
            return this;
        }

        /**
         * @param responseTypes See {@link ClientMetadata#responseTypes()}.
         * @return The builder
         */
        public Builder responseTypes(@Nullable List<@Nullable String> responseTypes) {
            this.responseTypes = responseTypes;
            return this;
        }

        /**
         * @param clientName See {@link ClientMetadata#clientName()}.
         * @return The builder
         */
        public Builder clientName(@Nullable String clientName) {
            this.clientName = clientName;
            return this;
        }

        /**
         * @param clientUri See {@link ClientMetadata#clientUri()}.
         * @return The builder
         */
        public Builder clientUri(@Nullable String clientUri) {
            this.clientUri = clientUri;
            return this;
        }

        /**
         * @param logoUri See {@link ClientMetadata#logoUri()}.
         * @return The builder
         */
        public Builder logoUri(@Nullable String logoUri) {
            this.logoUri = logoUri;
            return this;
        }

        /**
         * @param scope See {@link ClientMetadata#scope()}.
         * @return The builder
         */
        public Builder scope(@Nullable String scope) {
            this.scope = scope;
            return this;
        }

        /**
         * @param contacts See {@link ClientMetadata#contacts()}.
         * @return The builder
         */
        public Builder contacts(@Nullable List<@Nullable String> contacts) {
            this.contacts = contacts;
            return this;
        }

        /**
         * @param tosUri See {@link ClientMetadata#tosUri()}.
         * @return The builder
         */
        public Builder tosUri(@Nullable String tosUri) {
            this.tosUri = tosUri;
            return this;
        }

        /**
         * @param policyUri See {@link ClientMetadata#policyUri()}.
         * @return The builder
         */
        public Builder policyUri(@Nullable String policyUri) {
            this.policyUri = policyUri;
            return this;
        }

        /**
         * @param jwksUri See {@link ClientMetadata#jwksUri()}.
         * @return The builder
         */
        public Builder jwksUri(@Nullable String jwksUri) {
            this.jwksUri = jwksUri;
            return this;
        }

        /**
         * @param jwks See {@link ClientMetadata#jwks()}.
         * @return The builder
         */
        public Builder jwks(@Nullable Map<String, @Nullable Object> jwks) {
            this.jwks = jwks;
            return this;
        }

        /**
         * @param softwareId See {@link ClientMetadata#softwareId()}.
         * @return The builder
         */
        public Builder softwareId(@Nullable String softwareId) {
            this.softwareId = softwareId;
            return this;
        }

        /**
         * @param softwareVersion See {@link ClientMetadata#softwareVersion()}.
         * @return The builder
         */
        public Builder softwareVersion(@Nullable String softwareVersion) {
            this.softwareVersion = softwareVersion;
            return this;
        }

        /**
         * @param softwareStatement See {@link ClientMetadata#softwareStatement()}.
         * @return The builder
         */
        public Builder softwareStatement(@Nullable String softwareStatement) {
            this.softwareStatement = softwareStatement;
            return this;
        }

        /**
         * @return The client metadata
         */
        public ClientMetadata build() {
            return new ClientMetadata(
                clientId,
                redirectUris,
                tokenEndpointAuthMethod,
                tokenEndpointAuthMethodsSupported,
                tokenEndpointAuthSigningAlg,
                tokenEndpointAuthSigningAlgValuesSupported,
                grantTypes,
                responseTypes,
                clientName,
                clientUri,
                logoUri,
                scope,
                contacts,
                tosUri,
                policyUri,
                jwksUri,
                jwks,
                softwareId,
                softwareVersion,
                softwareStatement);
        }
    }
}
