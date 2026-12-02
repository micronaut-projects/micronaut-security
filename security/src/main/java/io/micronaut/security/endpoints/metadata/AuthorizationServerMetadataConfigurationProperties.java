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

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.util.StringUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * {@link ConfigurationProperties} implementation of {@link AuthorizationServerMetadataConfiguration}.
 *
 * @since 5.6.0
 */
@Internal
@ConfigurationProperties(AuthorizationServerMetadataConfiguration.PREFIX)
class AuthorizationServerMetadataConfigurationProperties implements AuthorizationServerMetadataConfiguration {

    /**
     * The default enable value.
     */
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_ENABLED = false;

    private boolean enabled = DEFAULT_ENABLED;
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
    @NonNull
    private List<String> scopesSupported = List.of();
    @NonNull
    private List<String> responseTypesSupported = List.of();
    @NonNull
    private List<String> responseModesSupported = List.of();
    @NonNull
    private List<String> grantTypesSupported = List.of();
    @NonNull
    private List<String> tokenEndpointAuthMethodsSupported = List.of();
    @NonNull
    private List<String> tokenEndpointAuthSigningAlgValuesSupported = List.of();
    @Nullable
    private String serviceDocumentation;
    @NonNull
    private List<String> uiLocalesSupported = List.of();
    @Nullable
    private String opPolicyUri;
    @Nullable
    private String opTosUri;
    @Nullable
    private String revocationEndpoint;
    @NonNull
    private List<String> revocationEndpointAuthMethodsSupported = List.of();
    @NonNull
    private List<String> revocationEndpointAuthSigningAlgValuesSupported = List.of();
    @Nullable
    private String introspectionEndpoint;
    @NonNull
    private List<String> introspectionEndpointAuthMethodsSupported = List.of();
    @NonNull
    private List<String> introspectionEndpointAuthSigningAlgValuesSupported = List.of();
    @NonNull
    private List<String> codeChallengeMethodsSupported = List.of();

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Whether the OAuth 2.0 Authorization Server Metadata endpoint /.well-known/oauth-authorization-server is exposed. Default value false.
     * @param enabled Whether the endpoint is exposed
     */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    @Override
    @Nullable
    public String getIssuer() {
        return issuer;
    }

    /**
     * The authorization server's issuer identifier, a URL that uses the https scheme and has no query or fragment components. When it is not set, the issuer is derived from the Host and forwarded request headers, which clients control, so set it in production. Default value null.
     * @param issuer The value. A blank value unsets it.
     */
    public void setIssuer(@Nullable String issuer) {
        this.issuer = StringUtils.hasText(issuer) ? issuer : null;
    }

    @Override
    @Nullable
    public String getAuthorizationEndpoint() {
        return authorizationEndpoint;
    }

    /**
     * URL of the authorization endpoint. An absolute http or https URL with a host and without user information, or a path starting with / which is resolved against the origin of the issuer and the server context path. Any other value is logged and omitted. Default value null.
     * @param authorizationEndpoint The value. A blank value unsets it.
     */
    public void setAuthorizationEndpoint(@Nullable String authorizationEndpoint) {
        this.authorizationEndpoint = StringUtils.hasText(authorizationEndpoint) ? authorizationEndpoint : null;
    }

    @Override
    @Nullable
    public String getTokenEndpoint() {
        return tokenEndpoint;
    }

    /**
     * URL of the token endpoint. An absolute http or https URL with a host and without user information, or a path starting with / which is resolved against the origin of the issuer and the server context path. Any other value is logged and omitted. Default value null, which publishes the path of the refresh token endpoint when it is enabled.
     * @param tokenEndpoint The value. A blank value unsets it.
     */
    public void setTokenEndpoint(@Nullable String tokenEndpoint) {
        this.tokenEndpoint = StringUtils.hasText(tokenEndpoint) ? tokenEndpoint : null;
    }

    @Override
    @Nullable
    public String getJwksUri() {
        return jwksUri;
    }

    /**
     * URL of the JSON Web Key Set document. An absolute http or https URL with a host and without user information, or a path starting with / which is resolved against the origin of the issuer and the server context path. Any other value is logged and omitted. Default value null, which publishes the path of the keys endpoint when it is enabled.
     * @param jwksUri The value. A blank value unsets it.
     */
    public void setJwksUri(@Nullable String jwksUri) {
        this.jwksUri = StringUtils.hasText(jwksUri) ? jwksUri : null;
    }

    @Override
    @Nullable
    public String getRegistrationEndpoint() {
        return registrationEndpoint;
    }

    /**
     * URL of the dynamic client registration endpoint. An absolute http or https URL with a host and without user information, or a path starting with / which is resolved against the origin of the issuer and the server context path. Any other value is logged and omitted. Default value null.
     * @param registrationEndpoint The value. A blank value unsets it.
     */
    public void setRegistrationEndpoint(@Nullable String registrationEndpoint) {
        this.registrationEndpoint = StringUtils.hasText(registrationEndpoint) ? registrationEndpoint : null;
    }

    @Override
    @NonNull
    public List<String> getScopesSupported() {
        return scopesSupported;
    }

    /**
     * OAuth 2.0 scope values that the authorization server supports. Default value empty, which omits the claim.
     * @param scopesSupported The values
     */
    public void setScopesSupported(@Nullable List<String> scopesSupported) {
        this.scopesSupported = withoutBlankValues(scopesSupported);
    }

    @Override
    @NonNull
    public List<String> getResponseTypesSupported() {
        return responseTypesSupported;
    }

    /**
     * OAuth 2.0 response type values that the authorization server supports. Default value empty, which omits the claim.
     * @param responseTypesSupported The values
     */
    public void setResponseTypesSupported(@Nullable List<String> responseTypesSupported) {
        this.responseTypesSupported = withoutBlankValues(responseTypesSupported);
    }

    @Override
    @NonNull
    public List<String> getResponseModesSupported() {
        return responseModesSupported;
    }

    /**
     * OAuth 2.0 response mode values that the authorization server supports. Default value empty, which omits the claim.
     * @param responseModesSupported The values
     */
    public void setResponseModesSupported(@Nullable List<String> responseModesSupported) {
        this.responseModesSupported = withoutBlankValues(responseModesSupported);
    }

    @Override
    @NonNull
    public List<String> getGrantTypesSupported() {
        return grantTypesSupported;
    }

    /**
     * OAuth 2.0 grant type values that the authorization server supports. Default value empty, which publishes refresh_token when the token endpoint is derived from the refresh token endpoint.
     * @param grantTypesSupported The values
     */
    public void setGrantTypesSupported(@Nullable List<String> grantTypesSupported) {
        this.grantTypesSupported = withoutBlankValues(grantTypesSupported);
    }

    @Override
    @NonNull
    public List<String> getTokenEndpointAuthMethodsSupported() {
        return tokenEndpointAuthMethodsSupported;
    }

    /**
     * Client authentication methods supported by the token endpoint. Default value empty, which publishes none when the token endpoint is derived from the refresh token endpoint.
     * @param tokenEndpointAuthMethodsSupported The values
     */
    public void setTokenEndpointAuthMethodsSupported(@Nullable List<String> tokenEndpointAuthMethodsSupported) {
        this.tokenEndpointAuthMethodsSupported = withoutBlankValues(tokenEndpointAuthMethodsSupported);
    }

    @Override
    @NonNull
    public List<String> getTokenEndpointAuthSigningAlgValuesSupported() {
        return tokenEndpointAuthSigningAlgValuesSupported;
    }

    /**
     * JWS signing algorithms supported by the token endpoint for the signature on the JWT used to authenticate the client. Default value empty, which omits the claim.
     * @param tokenEndpointAuthSigningAlgValuesSupported The values
     */
    public void setTokenEndpointAuthSigningAlgValuesSupported(@Nullable List<String> tokenEndpointAuthSigningAlgValuesSupported) {
        this.tokenEndpointAuthSigningAlgValuesSupported = withoutBlankValues(tokenEndpointAuthSigningAlgValuesSupported);
    }

    @Override
    @Nullable
    public String getServiceDocumentation() {
        return serviceDocumentation;
    }

    /**
     * URL of a page with human-readable information that developers might need when using the authorization server. It must be an absolute http or https URL without user information; any other value is logged and omitted. Default value null.
     * @param serviceDocumentation The value. A blank value unsets it.
     */
    public void setServiceDocumentation(@Nullable String serviceDocumentation) {
        this.serviceDocumentation = StringUtils.hasText(serviceDocumentation) ? serviceDocumentation : null;
    }

    @Override
    @NonNull
    public List<String> getUiLocalesSupported() {
        return uiLocalesSupported;
    }

    /**
     * Languages and scripts supported for the user interface, as BCP 47 language tags. Default value empty, which omits the claim.
     * @param uiLocalesSupported The values
     */
    public void setUiLocalesSupported(@Nullable List<String> uiLocalesSupported) {
        this.uiLocalesSupported = withoutBlankValues(uiLocalesSupported);
    }

    @Override
    @Nullable
    public String getOpPolicyUri() {
        return opPolicyUri;
    }

    /**
     * URL of the authorization server's policy about how a client can use the data it provides. It must be an absolute http or https URL without user information; any other value is logged and omitted. Default value null.
     * @param opPolicyUri The value. A blank value unsets it.
     */
    public void setOpPolicyUri(@Nullable String opPolicyUri) {
        this.opPolicyUri = StringUtils.hasText(opPolicyUri) ? opPolicyUri : null;
    }

    @Override
    @Nullable
    public String getOpTosUri() {
        return opTosUri;
    }

    /**
     * URL of the authorization server's terms of service. It must be an absolute http or https URL without user information; any other value is logged and omitted. Default value null.
     * @param opTosUri The value. A blank value unsets it.
     */
    public void setOpTosUri(@Nullable String opTosUri) {
        this.opTosUri = StringUtils.hasText(opTosUri) ? opTosUri : null;
    }

    @Override
    @Nullable
    public String getRevocationEndpoint() {
        return revocationEndpoint;
    }

    /**
     * URL of the token revocation endpoint. An absolute http or https URL with a host and without user information, or a path starting with / which is resolved against the origin of the issuer and the server context path. Any other value is logged and omitted. Default value null.
     * @param revocationEndpoint The value. A blank value unsets it.
     */
    public void setRevocationEndpoint(@Nullable String revocationEndpoint) {
        this.revocationEndpoint = StringUtils.hasText(revocationEndpoint) ? revocationEndpoint : null;
    }

    @Override
    @NonNull
    public List<String> getRevocationEndpointAuthMethodsSupported() {
        return revocationEndpointAuthMethodsSupported;
    }

    /**
     * Client authentication methods supported by the revocation endpoint. Default value empty, which omits the claim.
     * @param revocationEndpointAuthMethodsSupported The values
     */
    public void setRevocationEndpointAuthMethodsSupported(@Nullable List<String> revocationEndpointAuthMethodsSupported) {
        this.revocationEndpointAuthMethodsSupported = withoutBlankValues(revocationEndpointAuthMethodsSupported);
    }

    @Override
    @NonNull
    public List<String> getRevocationEndpointAuthSigningAlgValuesSupported() {
        return revocationEndpointAuthSigningAlgValuesSupported;
    }

    /**
     * JWS signing algorithms supported by the revocation endpoint for the signature on the JWT used to authenticate the client. Default value empty, which omits the claim.
     * @param revocationEndpointAuthSigningAlgValuesSupported The values
     */
    public void setRevocationEndpointAuthSigningAlgValuesSupported(@Nullable List<String> revocationEndpointAuthSigningAlgValuesSupported) {
        this.revocationEndpointAuthSigningAlgValuesSupported = withoutBlankValues(revocationEndpointAuthSigningAlgValuesSupported);
    }

    @Override
    @Nullable
    public String getIntrospectionEndpoint() {
        return introspectionEndpoint;
    }

    /**
     * URL of the token introspection endpoint. An absolute http or https URL with a host and without user information, or a path starting with / which is resolved against the origin of the issuer and the server context path. Any other value is logged and omitted. Default value null, which publishes the path of the introspection endpoint when it is enabled.
     * @param introspectionEndpoint The value. A blank value unsets it.
     */
    public void setIntrospectionEndpoint(@Nullable String introspectionEndpoint) {
        this.introspectionEndpoint = StringUtils.hasText(introspectionEndpoint) ? introspectionEndpoint : null;
    }

    @Override
    @NonNull
    public List<String> getIntrospectionEndpointAuthMethodsSupported() {
        return introspectionEndpointAuthMethodsSupported;
    }

    /**
     * Client authentication methods supported by the introspection endpoint. Default value empty, which omits the claim.
     * @param introspectionEndpointAuthMethodsSupported The values
     */
    public void setIntrospectionEndpointAuthMethodsSupported(@Nullable List<String> introspectionEndpointAuthMethodsSupported) {
        this.introspectionEndpointAuthMethodsSupported = withoutBlankValues(introspectionEndpointAuthMethodsSupported);
    }

    @Override
    @NonNull
    public List<String> getIntrospectionEndpointAuthSigningAlgValuesSupported() {
        return introspectionEndpointAuthSigningAlgValuesSupported;
    }

    /**
     * JWS signing algorithms supported by the introspection endpoint for the signature on the JWT used to authenticate the client. Default value empty, which omits the claim.
     * @param introspectionEndpointAuthSigningAlgValuesSupported The values
     */
    public void setIntrospectionEndpointAuthSigningAlgValuesSupported(@Nullable List<String> introspectionEndpointAuthSigningAlgValuesSupported) {
        this.introspectionEndpointAuthSigningAlgValuesSupported = withoutBlankValues(introspectionEndpointAuthSigningAlgValuesSupported);
    }

    @Override
    @NonNull
    public List<String> getCodeChallengeMethodsSupported() {
        return codeChallengeMethodsSupported;
    }

    /**
     * Proof Key for Code Exchange (PKCE) code challenge methods supported by the authorization server. Default value empty, which omits the claim.
     * @param codeChallengeMethodsSupported The values
     */
    public void setCodeChallengeMethodsSupported(@Nullable List<String> codeChallengeMethodsSupported) {
        this.codeChallengeMethodsSupported = withoutBlankValues(codeChallengeMethodsSupported);
    }

    @NonNull
    private static List<String> withoutBlankValues(@Nullable List<String> values) {
        if (values == null) {
            return List.of();
        }
        return List.copyOf(values.stream().filter(StringUtils::hasText).toList());
    }
}
