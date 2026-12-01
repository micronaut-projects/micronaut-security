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

import com.fasterxml.jackson.annotation.JsonProperty;
import io.micronaut.core.annotation.Experimental;
import io.micronaut.serde.annotation.Serdeable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Map;

/**
 * Client Metadata as defined in RFC 7591, OAuth 2.0 Dynamic Client Registration Protocol, plus the {@code client_id}
 * property that a client metadata document published at the client identifier URL contains.
 * All the fields are optional.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7591#section-2">RFC 7591 Section 2. Client Metadata</a>
 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/">OAuth Client ID Metadata Document</a>
 * @param clientId The client identifier. In a client metadata document it is the URL the document is published at, as defined by the OAuth Client ID Metadata Document draft. It is not one of the RFC 7591 Section 2 fields.
 * @param redirectUris Array of redirection URI strings for use in redirect-based flows such as the authorization code and implicit flows.
 * @param tokenEndpointAuthMethod String indicator of the requested authentication method for the token endpoint. For example {@code none}, {@code private_key_jwt}, {@code client_secret_post} or {@code client_secret_basic}. RFC 7591 defaults it to {@code client_secret_basic} when omitted, but a client metadata document must not use a method based on a shared secret ({@code client_secret_basic}, {@code client_secret_post} or {@code client_secret_jwt}).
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
 * @since 5.6.0
 */
@Serdeable
@Experimental
public record ClientMetadata(
    @JsonProperty("client_id")
    @Nullable
    String clientId,

    @JsonProperty("redirect_uris")
    @Nullable
    List<String> redirectUris,

    @JsonProperty("token_endpoint_auth_method")
    @Nullable
    String tokenEndpointAuthMethod,

    @JsonProperty("grant_types")
    @Nullable
    List<String> grantTypes,

    @JsonProperty("response_types")
    @Nullable
    List<String> responseTypes,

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
    List<String> contacts,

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
    Map<String, Object> jwks,

    @JsonProperty("software_id")
    @Nullable
    String softwareId,

    @JsonProperty("software_version")
    @Nullable
    String softwareVersion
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
     * Builder for {@link ClientMetadata}. Every property is optional.
     */
    public static final class Builder {
        private @Nullable String clientId;
        private @Nullable List<String> redirectUris;
        private @Nullable String tokenEndpointAuthMethod;
        private @Nullable List<String> grantTypes;
        private @Nullable List<String> responseTypes;
        private @Nullable String clientName;
        private @Nullable String clientUri;
        private @Nullable String logoUri;
        private @Nullable String scope;
        private @Nullable List<String> contacts;
        private @Nullable String tosUri;
        private @Nullable String policyUri;
        private @Nullable String jwksUri;
        private @Nullable Map<String, Object> jwks;
        private @Nullable String softwareId;
        private @Nullable String softwareVersion;

        private Builder() {
        }

        /**
         * @param clientId See {@link ClientMetadata#clientId()}.
         * @return The builder
         */
        @NonNull
        public Builder clientId(@Nullable String clientId) {
            this.clientId = clientId;
            return this;
        }

        /**
         * @param redirectUris See {@link ClientMetadata#redirectUris()}.
         * @return The builder
         */
        @NonNull
        public Builder redirectUris(@Nullable List<String> redirectUris) {
            this.redirectUris = redirectUris;
            return this;
        }

        /**
         * @param tokenEndpointAuthMethod See {@link ClientMetadata#tokenEndpointAuthMethod()}.
         * @return The builder
         */
        @NonNull
        public Builder tokenEndpointAuthMethod(@Nullable String tokenEndpointAuthMethod) {
            this.tokenEndpointAuthMethod = tokenEndpointAuthMethod;
            return this;
        }

        /**
         * @param grantTypes See {@link ClientMetadata#grantTypes()}.
         * @return The builder
         */
        @NonNull
        public Builder grantTypes(@Nullable List<String> grantTypes) {
            this.grantTypes = grantTypes;
            return this;
        }

        /**
         * @param responseTypes See {@link ClientMetadata#responseTypes()}.
         * @return The builder
         */
        @NonNull
        public Builder responseTypes(@Nullable List<String> responseTypes) {
            this.responseTypes = responseTypes;
            return this;
        }

        /**
         * @param clientName See {@link ClientMetadata#clientName()}.
         * @return The builder
         */
        @NonNull
        public Builder clientName(@Nullable String clientName) {
            this.clientName = clientName;
            return this;
        }

        /**
         * @param clientUri See {@link ClientMetadata#clientUri()}.
         * @return The builder
         */
        @NonNull
        public Builder clientUri(@Nullable String clientUri) {
            this.clientUri = clientUri;
            return this;
        }

        /**
         * @param logoUri See {@link ClientMetadata#logoUri()}.
         * @return The builder
         */
        @NonNull
        public Builder logoUri(@Nullable String logoUri) {
            this.logoUri = logoUri;
            return this;
        }

        /**
         * @param scope See {@link ClientMetadata#scope()}.
         * @return The builder
         */
        @NonNull
        public Builder scope(@Nullable String scope) {
            this.scope = scope;
            return this;
        }

        /**
         * @param contacts See {@link ClientMetadata#contacts()}.
         * @return The builder
         */
        @NonNull
        public Builder contacts(@Nullable List<String> contacts) {
            this.contacts = contacts;
            return this;
        }

        /**
         * @param tosUri See {@link ClientMetadata#tosUri()}.
         * @return The builder
         */
        @NonNull
        public Builder tosUri(@Nullable String tosUri) {
            this.tosUri = tosUri;
            return this;
        }

        /**
         * @param policyUri See {@link ClientMetadata#policyUri()}.
         * @return The builder
         */
        @NonNull
        public Builder policyUri(@Nullable String policyUri) {
            this.policyUri = policyUri;
            return this;
        }

        /**
         * @param jwksUri See {@link ClientMetadata#jwksUri()}.
         * @return The builder
         */
        @NonNull
        public Builder jwksUri(@Nullable String jwksUri) {
            this.jwksUri = jwksUri;
            return this;
        }

        /**
         * @param jwks See {@link ClientMetadata#jwks()}.
         * @return The builder
         */
        @NonNull
        public Builder jwks(@Nullable Map<String, Object> jwks) {
            this.jwks = jwks;
            return this;
        }

        /**
         * @param softwareId See {@link ClientMetadata#softwareId()}.
         * @return The builder
         */
        @NonNull
        public Builder softwareId(@Nullable String softwareId) {
            this.softwareId = softwareId;
            return this;
        }

        /**
         * @param softwareVersion See {@link ClientMetadata#softwareVersion()}.
         * @return The builder
         */
        @NonNull
        public Builder softwareVersion(@Nullable String softwareVersion) {
            this.softwareVersion = softwareVersion;
            return this;
        }

        /**
         * @return The client metadata
         */
        @NonNull
        public ClientMetadata build() {
            return new ClientMetadata(
                clientId,
                redirectUris,
                tokenEndpointAuthMethod,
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
                softwareVersion);
        }
    }
}
