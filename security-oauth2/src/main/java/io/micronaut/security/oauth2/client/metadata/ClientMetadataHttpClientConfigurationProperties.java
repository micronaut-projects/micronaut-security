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

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.core.annotation.Internal;

/**
 * {@link ConfigurationProperties} implementation of {@link ClientMetadataHttpClientConfiguration}.
 *
 * @since 5.6.0
 */
@Internal
@ConfigurationProperties(ClientMetadataHttpClientConfiguration.PREFIX)
class ClientMetadataHttpClientConfigurationProperties implements ClientMetadataHttpClientConfiguration {

    /**
     * The default allow HTTP value.
     */
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_ALLOW_HTTP = false;

    /**
     * The default allow custom ports value.
     */
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_ALLOW_CUSTOM_PORTS = false;

    /**
     * The default allow loopback value.
     */
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_ALLOW_LOOPBACK = false;

    /**
     * The default allow root path value.
     */
    @SuppressWarnings("WeakerAccess")
    public static final boolean DEFAULT_ALLOW_ROOT_PATH = false;

    private boolean allowHttp = DEFAULT_ALLOW_HTTP;
    private boolean allowCustomPorts = DEFAULT_ALLOW_CUSTOM_PORTS;
    private boolean allowLoopback = DEFAULT_ALLOW_LOOPBACK;
    private boolean allowRootPath = DEFAULT_ALLOW_ROOT_PATH;

    @Override
    public boolean isAllowHttp() {
        return allowHttp;
    }

    /**
     * Whether client metadata documents are also fetched over plain http. For tests and local development only. Default value: {@value #DEFAULT_ALLOW_HTTP}.
     *
     * @param allowHttp Whether plain http is allowed
     */
    public void setAllowHttp(boolean allowHttp) {
        this.allowHttp = allowHttp;
    }

    @Override
    public boolean isAllowCustomPorts() {
        return allowCustomPorts;
    }

    /**
     * Whether client metadata documents are also fetched from a port other than the default port of the scheme. Default value: {@value #DEFAULT_ALLOW_CUSTOM_PORTS}.
     *
     * @param allowCustomPorts Whether ports other than the default one are allowed
     */
    public void setAllowCustomPorts(boolean allowCustomPorts) {
        this.allowCustomPorts = allowCustomPorts;
    }

    @Override
    public boolean isAllowLoopback() {
        return allowLoopback;
    }

    /**
     * Whether client metadata documents are also fetched from the loopback addresses every listener of the running Netty HTTP server is bound to, when all of them are loopback addresses. Other internal addresses stay forbidden. For tests and local development only: it must not be enabled in production. Default value: {@value #DEFAULT_ALLOW_LOOPBACK}.
     *
     * @param allowLoopback Whether loopback addresses are allowed
     */
    public void setAllowLoopback(boolean allowLoopback) {
        this.allowLoopback = allowLoopback;
    }

    @Override
    public boolean isAllowRootPath() {
        return allowRootPath;
    }

    /**
     * Whether client metadata documents are also fetched from a client identifier whose path is /, such as the client identifier of an IndieAuth client. A deviation from Section 3 of draft 03, which requires a path other than /. It relaxes no protection against server-side request forgery and may be enabled in production. A client identifier with an empty path stays rejected. Default value: {@value #DEFAULT_ALLOW_ROOT_PATH}.
     *
     * @param allowRootPath Whether the path / is allowed
     */
    public void setAllowRootPath(boolean allowRootPath) {
        this.allowRootPath = allowRootPath;
    }
}
