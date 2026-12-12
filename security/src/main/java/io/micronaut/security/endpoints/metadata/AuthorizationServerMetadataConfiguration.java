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

import io.micronaut.core.annotation.Experimental;
import io.micronaut.core.util.Toggleable;
import io.micronaut.security.config.SecurityConfigurationProperties;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Configuration of the OAuth 2.0 Authorization Server Metadata endpoint.
 * Endpoint values may be absolute URLs or paths. Paths are resolved against the origin of the issuer and the server context path.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8414#section-2">RFC 8414 Section 2, Authorization Server Metadata</a>
 * @since 5.6.0
 */
@Experimental
public interface AuthorizationServerMetadataConfiguration extends Toggleable {

    /**
     * Well-known path of the OAuth 2.0 Authorization Server Metadata document.
     */
    String PATH = "/.well-known/oauth-authorization-server";

    /**
     * Configuration prefix.
     */
    String PREFIX = SecurityConfigurationProperties.PREFIX + ".endpoints.authorization-server-metadata";

    /**
     * Property which enables the endpoint.
     */
    String PROPERTY_ENABLED = PREFIX + ".enabled";

    /**
     * The authorization server's issuer identifier. When {@code null}, the issuer is derived from the request.
     *
     * @return The authorization server's issuer identifier. When {@code null}, the issuer is derived from the request.
     */
    @Nullable
    String getIssuer();

    /**
     * URL or path of the authorization endpoint.
     *
     * @return URL or path of the authorization endpoint.
     */
    @Nullable
    String getAuthorizationEndpoint();

    /**
     * URL or path of the token endpoint.
     *
     * @return URL or path of the token endpoint.
     */
    @Nullable
    String getTokenEndpoint();

    /**
     * URL or path of the JSON Web Key Set document.
     *
     * @return URL or path of the JSON Web Key Set document.
     */
    @Nullable
    String getJwksUri();

    /**
     * URL or path of the dynamic client registration endpoint.
     *
     * @return URL or path of the dynamic client registration endpoint.
     */
    @Nullable
    String getRegistrationEndpoint();

    /**
     * Supported OAuth 2.0 scope values.
     *
     * @return Supported OAuth 2.0 scope values.
     */
    @NonNull
    List<String> getScopesSupported();

    /**
     * Supported OAuth 2.0 response type values.
     *
     * @return Supported OAuth 2.0 response type values.
     */
    @NonNull
    List<String> getResponseTypesSupported();

    /**
     * Supported OAuth 2.0 response mode values.
     *
     * @return Supported OAuth 2.0 response mode values.
     */
    @NonNull
    List<String> getResponseModesSupported();

    /**
     * Supported OAuth 2.0 grant type values.
     *
     * @return Supported OAuth 2.0 grant type values.
     */
    @NonNull
    List<String> getGrantTypesSupported();

    /**
     * Client authentication methods supported by the token endpoint.
     *
     * @return Client authentication methods supported by the token endpoint.
     */
    @NonNull
    List<String> getTokenEndpointAuthMethodsSupported();

    /**
     * JWS signing algorithms supported by the token endpoint for the signature on the JWT used to authenticate the client.
     *
     * @return JWS signing algorithms supported by the token endpoint for the signature on the JWT used to authenticate the client.
     */
    @NonNull
    List<String> getTokenEndpointAuthSigningAlgValuesSupported();

    /**
     * URL of a page with human-readable information for developers.
     *
     * @return URL of a page with human-readable information for developers.
     */
    @Nullable
    String getServiceDocumentation();

    /**
     * Languages and scripts supported for the user interface, as BCP 47 language tags.
     *
     * @return Languages and scripts supported for the user interface, as BCP 47 language tags.
     */
    @NonNull
    List<String> getUiLocalesSupported();

    /**
     * URL of the authorization server's policy about how a client can use the data it provides.
     *
     * @return URL of the authorization server's policy about how a client can use the data it provides.
     */
    @Nullable
    String getOpPolicyUri();

    /**
     * URL of the authorization server's terms of service.
     *
     * @return URL of the authorization server's terms of service.
     */
    @Nullable
    String getOpTosUri();

    /**
     * URL or path of the revocation endpoint.
     *
     * @return URL or path of the revocation endpoint.
     */
    @Nullable
    String getRevocationEndpoint();

    /**
     * Client authentication methods supported by the revocation endpoint.
     *
     * @return Client authentication methods supported by the revocation endpoint.
     */
    @NonNull
    List<String> getRevocationEndpointAuthMethodsSupported();

    /**
     * JWS signing algorithms supported by the revocation endpoint for the signature on the JWT used to authenticate the client.
     *
     * @return JWS signing algorithms supported by the revocation endpoint for the signature on the JWT used to authenticate the client.
     */
    @NonNull
    List<String> getRevocationEndpointAuthSigningAlgValuesSupported();

    /**
     * URL or path of the introspection endpoint.
     *
     * @return URL or path of the introspection endpoint.
     */
    @Nullable
    String getIntrospectionEndpoint();

    /**
     * Client authentication methods supported by the introspection endpoint.
     *
     * @return Client authentication methods supported by the introspection endpoint.
     */
    @NonNull
    List<String> getIntrospectionEndpointAuthMethodsSupported();

    /**
     * JWS signing algorithms supported by the introspection endpoint for the signature on the JWT used to authenticate the client.
     *
     * @return JWS signing algorithms supported by the introspection endpoint for the signature on the JWT used to authenticate the client.
     */
    @NonNull
    List<String> getIntrospectionEndpointAuthSigningAlgValuesSupported();

    /**
     * Proof Key for Code Exchange (PKCE) code challenge methods supported by the authorization server.
     *
     * @return Proof Key for Code Exchange (PKCE) code challenge methods supported by the authorization server.
     */
    @NonNull
    List<String> getCodeChallengeMethodsSupported();
}
