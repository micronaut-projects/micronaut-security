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

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * Access token request of the OAuth 2.0 authorization code grant with resource indicators. The client indicates the
 * target services or resources where it intends to use the requested access token, in addition to the parameters of
 * RFC 6749 Section 4.1.3. The authorization server can use them to determine the policy to apply to the request and
 * the audience of the access token.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc8707/#section-2.2">RFC 8707 2.2 Resource Parameter in Access Token Request</a>
 */
@Serdeable
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public class ResourceAccessTokenRequest extends AccessTokenRequest {

    /**
     * Target services or resources where the client intends to use the requested access token. The request carries
     * one {@code resource} parameter per value. Each value MUST be an absolute URI, MUST NOT include a fragment
     * component and SHOULD NOT include a query component.
     */
    @NonNull
    private final List<String> resource;

    /**
     * @param grantType Grant type. Value MUST be set to {@code authorization_code}.
     * @param code The authorization code received from the authorization server.
     * @param redirectUri Redirection URI, required if it was included in the authorization request. If included, its
     *                    value MUST be identical to the one in the authorization request.
     * @param clientId The client identifier, required if the client is not authenticating with the authorization server.
     * @param resource Target services or resources where the client intends to use the requested access token.
     *                 Each value is an absolute URI without a fragment component.
     * @since 5.6.0
     */
    public ResourceAccessTokenRequest(@NonNull String grantType,
                                      @NonNull String code,
                                      @Nullable String redirectUri,
                                      @Nullable String clientId,
                                      @NonNull List<String> resource) {
        super(grantType, code, redirectUri, clientId);
        this.resource = List.copyOf(resource);
    }

    /**
     * @return Target services or resources where the client intends to use the requested access token, one entry per
     * {@code resource} parameter. The list is unmodifiable.
     * @since 5.6.0
     */
    @NonNull
    public List<String> getResource() {
        return resource;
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
     * Builder for {@link ResourceAccessTokenRequest}.
     * {@code code} and at least one {@code resource} are required. {@code grantType} defaults to
     * {@link AccessTokenRequest#GRANT_TYPE_AUTHORIZATION_CODE}.
     *
     * @since 5.6.0
     */
    public static final class Builder extends AccessTokenRequest.Builder {
        private final List<String> resource = new ArrayList<>();

        private Builder() {
        }

        /**
         * Adds a target service or resource. Call it once per resource to request an access token for several
         * resources.
         *
         * @param resource Absolute URI of the target service or resource, without a fragment component.
         * @return this builder
         * @since 5.6.0
         */
        @NonNull
        public Builder resource(@NonNull String resource) {
            this.resource.add(resource);
            return this;
        }

        /**
         * Adds several target services or resources.
         *
         * @param resources Absolute URIs of the target services or resources, without a fragment component.
         * @return this builder
         * @since 5.6.0
         */
        @NonNull
        public Builder resources(@NonNull Collection<String> resources) {
            this.resource.addAll(resources);
            return this;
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
         * @param redirectUri Redirection URI matching the authorization request, if included.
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
         * Builds the access token request.
         *
         * @return The access token request
         * @throws NullPointerException if {@code grantType}, {@code code} or a resource is not set
         * @throws IllegalArgumentException if no resource is set, or a resource is not an absolute URI or includes a fragment component
         * @since 5.6.0
         */
        @Override
        @NonNull
        public ResourceAccessTokenRequest build() {
            AccessTokenRequest request = super.build();
            if (resource.isEmpty()) {
                throw new IllegalArgumentException("at least one resource must be set");
            }
            resource.forEach(Builder::validateResource);
            return new ResourceAccessTokenRequest(request.getGrantType(),
                request.getCode(),
                request.getRedirectUri(),
                request.getClientId(),
                resource);
        }

        private static void validateResource(String resource) {
            Objects.requireNonNull(resource, "resource must not be null");
            URI uri;
            try {
                uri = new URI(resource);
            } catch (URISyntaxException e) {
                throw new IllegalArgumentException("resource must be an absolute URI", e);
            }
            if (!uri.isAbsolute()) {
                throw new IllegalArgumentException("resource must be an absolute URI");
            }
            if (uri.getRawFragment() != null) {
                throw new IllegalArgumentException("resource must not include a fragment component");
            }
        }
    }
}
