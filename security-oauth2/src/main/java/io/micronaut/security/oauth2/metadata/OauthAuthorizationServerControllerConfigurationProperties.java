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

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.core.util.StringUtils;
import io.micronaut.security.config.SecurityConfigurationProperties;
import io.micronaut.security.endpoints.ControllerConfigurationProperties;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.S256PkceGenerator;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * {@link ConfigurationProperties} implementation of {@link OauthAuthorizationServerControllerConfiguration}.
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc8414">RFC 8414: OAuth 2.0 Authorization Server Metadata</a>
 * @since 5.6.0
 */
@ConfigurationProperties(OauthAuthorizationServerControllerConfigurationProperties.PREFIX)
public class OauthAuthorizationServerControllerConfigurationProperties extends ControllerConfigurationProperties implements OauthAuthorizationServerControllerConfiguration {
    /**
     * The configuration prefix.
     */
    public static final String PREFIX = SecurityConfigurationProperties.PREFIX + ".endpoints.oauth.server";

    /**
     * The default enable value.
     */
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_ENABLED = false;

    /**
     * The default path.
     */
    @SuppressWarnings("WeakerAccess")
    public static final String DEFAULT_PATH = "/.well-known/oauth-authorization-server";

    /**
     * The default supported code challenge methods: {@code S256}.
     */
    @SuppressWarnings("WeakerAccess")
    public static final List<String> DEFAULT_CODE_CHALLENGE_METHODS_SUPPORTED = List.of(S256PkceGenerator.CODE_CHALLENGE_METHOD_S256);

    @Nullable
    private String issuer;

    @NonNull
    private List<String> codeChallengeMethodsSupported = DEFAULT_CODE_CHALLENGE_METHODS_SUPPORTED;

    @Nullable
    private List<String> scopesSupported;

    /**
     * Creates the configuration with the default path ({@value #DEFAULT_PATH}).
     */
    public OauthAuthorizationServerControllerConfigurationProperties() {
        super(DEFAULT_PATH);
    }

    /**
     * Sets whether the {@link OauthAuthorizationServerController} is enabled. Default value ({@value #DEFAULT_ENABLED}).
     *
     * @param enabled True if is enabled
     */
    @Override
    public void setEnabled(boolean enabled) {
        super.setEnabled(enabled);
    }

    /**
     * Sets the path to map the {@link OauthAuthorizationServerController} to. Default value ({@value #DEFAULT_PATH}).
     *
     * @param path The path
     */
    @Override
    public void setPath(String path) {
        if (StringUtils.isNotEmpty(path)) {
            super.setPath(path);
        }
    }

    @Override
    @Nullable
    public String getIssuer() {
        return issuer;
    }

    /**
     * The authorization server's issuer identifier, published as the {@code issuer} metadata value. It must be a URL that uses the https scheme and has no query or fragment components. For example, {@code https://auth.example.com}.
     *
     * @param issuer The issuer identifier
     */
    public void setIssuer(@Nullable String issuer) {
        this.issuer = issuer;
    }

    @Override
    @Nullable
    public List<String> getScopesSupported() {
        return scopesSupported;
    }

    /**
     * The OAuth 2.0 scope values that this authorization server supports, published as the {@code scopes_supported} metadata value. For example, {@code openid}, {@code profile} or {@code mcp}.
     *
     * @param scopesSupported The supported scopes
     */
    public void setScopesSupported(@Nullable List<String> scopesSupported) {
        this.scopesSupported = scopesSupported;
    }

    @Override
    @NonNull
    public List<String> getCodeChallengeMethodsSupported() {
        return codeChallengeMethodsSupported;
    }

    /**
     * The PKCE code challenge methods that this authorization server accepts, published as the {@code code_challenge_methods_supported} metadata value. Supported values are {@code S256} and {@code plain}. Default value ({@code S256}). Only add {@code plain} for clients that cannot use {@code S256}. With an empty list the authorization server accepts no code challenge, which is a configuration error unless the authorization endpoint does not require PKCE.
     *
     * @param codeChallengeMethodsSupported The supported code challenge methods
     */
    public void setCodeChallengeMethodsSupported(@Nullable List<String> codeChallengeMethodsSupported) {
        this.codeChallengeMethodsSupported = codeChallengeMethodsSupported == null ? List.of() : codeChallengeMethodsSupported;
    }
}
