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
package io.micronaut.security.oauth2.endpoint.authorization;

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.util.StringUtils;
import io.micronaut.security.config.SecurityConfigurationProperties;
import io.micronaut.security.endpoints.ControllerConfigurationProperties;
import org.jspecify.annotations.NonNull;

import java.time.Duration;

/**
 * {@link ConfigurationProperties} implementation of {@link AuthorizationControllerConfiguration}.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
@ConfigurationProperties(AuthorizationControllerConfigurationProperties.PREFIX)
public class AuthorizationControllerConfigurationProperties extends ControllerConfigurationProperties implements AuthorizationControllerConfiguration {

    /**
     * The configuration prefix.
     */
    public static final String PREFIX = SecurityConfigurationProperties.PREFIX + ".endpoints.oauth.authorization";

    /**
     * The default enable value. The {@link AuthorizationController} is enabled by default, but it is only loaded if
     * the application provides the beans it requires.
     */
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_ENABLED = true;

    /**
     * The default path.
     */
    @SuppressWarnings("WeakerAccess")
    public static final String DEFAULT_PATH = "/oauth/authorize";

    /**
     * The default lifetime of an authorization code in seconds.
     */
    @SuppressWarnings("WeakerAccess")
    public static final long DEFAULT_CODE_EXPIRATION_SECONDS = 60;

    /**
     * The default value of whether PKCE is required.
     */
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_PKCE_REQUIRED = true;

    @NonNull
    private Duration codeExpiration = Duration.ofSeconds(DEFAULT_CODE_EXPIRATION_SECONDS);

    private boolean pkceRequired = DEFAULT_PKCE_REQUIRED;

    /**
     * Creates the configuration with the default path ({@value #DEFAULT_PATH}).
     */
    public AuthorizationControllerConfigurationProperties() {
        super(DEFAULT_PATH);
        super.setEnabled(DEFAULT_ENABLED);
    }

    /**
     * Sets whether the {@link AuthorizationController} is enabled. Default value ({@value #DEFAULT_ENABLED}). Even if enabled, the endpoint is only exposed if the application provides the beans it requires.
     *
     * @param enabled True if is enabled
     */
    @Override
    public void setEnabled(boolean enabled) {
        super.setEnabled(enabled);
    }

    /**
     * Sets the path to map the {@link AuthorizationController} to. Default value ({@value #DEFAULT_PATH}).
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
    @NonNull
    public Duration getCodeExpiration() {
        return codeExpiration;
    }

    /**
     * How long an authorization code can be redeemed after it is issued. Keep it short: RFC 6749 recommends a maximum of 10 minutes. Default value (60 seconds).
     *
     * @param codeExpiration The lifetime of an authorization code
     */
    public void setCodeExpiration(@NonNull Duration codeExpiration) {
        this.codeExpiration = codeExpiration;
    }

    @Override
    public boolean isPkceRequired() {
        return pkceRequired;
    }

    /**
     * Whether an authorization request must include a PKCE code challenge. If it is required, the authorization server must support at least one code challenge method. Default value ({@value #DEFAULT_PKCE_REQUIRED}).
     *
     * @param pkceRequired True if a code challenge is required
     */
    public void setPkceRequired(boolean pkceRequired) {
        this.pkceRequired = pkceRequired;
    }
}
