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

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * Authorization request of the OAuth 2.0 authorization code grant with resource indicators. The client indicates the
 * target services or resources where it intends to use the requested access token, in addition to the parameters of
 * RFC 6749 Section 4.1.1. The authorization server can use them to determine the policy to apply to the request and
 * the audience of the access token.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc8707/#section-2.1">RFC8707 2.1 Resource Parameter in Authorization Request</a>
 */
@Serdeable
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public class ResourceAuthorizationRequest extends GenericAuthorizationRequest {

    /**
     * Target services or resources where the client intends to use the requested access token. The request carries
     * one {@code resource} parameter per value. Each value MUST be an absolute URI, MUST NOT include a fragment
     * component and SHOULD NOT include a query component.
     */
    @NonNull
    private final List<String> resource;

    /**
     * @param responseType Response type. Value MUST be set to {@code code}.
     * @param clientId The client identifier.
     * @param redirectUri Redirection URI to which the authorization server sends the user-agent back.
     * @param scope The scope of the access request, a list of space-delimited, case-sensitive strings.
     * @param state An opaque value used by the client to maintain state between the request and callback.
     * @param resource Target services or resources where the client intends to use the requested access token. Each value is an absolute URI without a fragment component.
     */
    public ResourceAuthorizationRequest(@NonNull String responseType,
                                        @NonNull String clientId,
                                        @Nullable String redirectUri,
                                        @Nullable String scope,
                                        @Nullable String state,
                                        @NonNull List<String> resource) {
        super(responseType, clientId, redirectUri, scope, state);
        this.resource = List.copyOf(resource);
    }

    /**
     * @return Target services or resources where the client intends to use the requested access token, one entry per
     * {@code resource} parameter. The list is unmodifiable.
     */
    @NonNull
    public List<String> getResource() {
        return resource;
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
     * Builder for {@link ResourceAuthorizationRequest}.
     * {@code clientId} and at least one {@code resource} are required. {@code responseType} defaults to
     * {@link GenericAuthorizationRequest#RESPONSE_TYPE_CODE}.
     */
    public static final class Builder extends GenericAuthorizationRequest.Builder {
        private final List<String> resource = new ArrayList<>();

        private Builder() {
        }

        /**
         * Adds a target service or resource. Call it once per resource to request an access token for several
         * resources.
         *
         * @param resource Absolute URI of the target service or resource, without a fragment component.
         * @return this builder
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
         */
        @NonNull
        public Builder resources(@NonNull Collection<String> resources) {
            this.resource.addAll(resources);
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
         * @throws NullPointerException if {@code responseType}, {@code clientId} or a resource is not set
         * @throws IllegalArgumentException if no resource is set, or a resource is not an absolute URI or includes a fragment component
         */
        @Override
        @NonNull
        public ResourceAuthorizationRequest build() {
            GenericAuthorizationRequest request = super.build();
            if (resource.isEmpty()) {
                throw new IllegalArgumentException("at least one resource must be set");
            }
            resource.forEach(Builder::validateResource);
            return new ResourceAuthorizationRequest(request.getResponseType(),
                request.getClientId(),
                request.getRedirectUri(),
                request.getScope(),
                request.getState(),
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
