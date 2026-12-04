/*
 * Copyright 2017-2023 original authors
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
package io.micronaut.security.oauth2.endpoint.token;

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.security.config.SecurityConfigurationProperties;
import io.micronaut.security.endpoints.ControllerConfigurationProperties;

import java.util.List;

/**
 * Configures the provided {@link ReactiveTokenController}.
 *
 * @author Sergio del Amo
 * @since 1.0
 */
@Requires(property = TokenControllerConfigurationProperties.PREFIX + ".enabled", notEquals = StringUtils.FALSE, defaultValue = StringUtils.TRUE)
@ConfigurationProperties(TokenControllerConfigurationProperties.PREFIX)
public class TokenControllerConfigurationProperties extends ControllerConfigurationProperties implements TokenControllerConfiguration {

    public static final String PREFIX = SecurityConfigurationProperties.PREFIX + ".endpoints.oauth";

    /**
     * The default enable value.
     * @deprecated Not used. {@link ControllerConfigurationProperties#DEFAULT_ENABLED} is used instead.
     */
    @Deprecated(forRemoval = true, since = "4.11.0")
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_ENABLED = true;

    /**
     * The default path.
     */
    @SuppressWarnings("WeakerAccess")
    public static final String DEFAULT_PATH = "/oauth/access_token";

    /**
     * Default Get Allowed.
     */
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_GETALLOWED = true;

    private boolean getAllowed = DEFAULT_GETALLOWED;

    private List<String> authMethodsSupported = List.of("client_secret_post", "client_secret_basic", "none");

    public TokenControllerConfigurationProperties() {
        super(DEFAULT_PATH);
    }

    /**
     * Sets whether the {@link ReactiveTokenController} is enabled. Default value ({@value #DEFAULT_ENABLED}).
     *
     * @param enabled True if is enabled
     */
    @Override
    public void setEnabled(boolean enabled) {
        super.setEnabled(enabled);
    }

    /**
     * Sets the path to map the {@link ReactiveTokenController} to. Default value ({@value #DEFAULT_PATH}).
     *
     * @param path The path
     */
    @Override
    public void setPath(String path) {
        if (StringUtils.isNotEmpty(path)) {
            super.setPath(path);
        }
    }

    /**
     * @return True if refresh requests can be GET
     */
    @Override
    public boolean isGetAllowed() {
        return this.getAllowed;
    }

    /**
     *  Enables HTTP GET invocations of refresh token requests. Only applies
     *  to requests sending a cookie (JWT_REFRESH_TOKEN). Default value ({@value #DEFAULT_GETALLOWED}).
     * @param getAllowed Whether Http GET should be supported.
     */
    public void setGetAllowed(boolean getAllowed) {
        this.getAllowed = getAllowed;
    }

    @Override
    public List<String> getAuthMethodsSupported() {
        return authMethodsSupported;
    }

    public void setAuthMethodsSupported(List<String> authMethodsSupported) {
        this.authMethodsSupported = authMethodsSupported;
    }
}
