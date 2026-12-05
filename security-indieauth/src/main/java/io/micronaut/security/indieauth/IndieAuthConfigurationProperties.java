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
package io.micronaut.security.indieauth;

import io.micronaut.context.annotation.ConfigurationProperties;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * {@link ConfigurationProperties} implementation of {@link IndieAuthConfiguration}.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@ConfigurationProperties(IndieAuthConfiguration.PREFIX)
final class IndieAuthConfigurationProperties implements IndieAuthConfiguration {

    private static final boolean DEFAULT_ENABLED = true;
    private static final boolean DEFAULT_LEGACY_DISCOVERY = true;
    private static final int DEFAULT_MAX_REDIRECTS = 5;
    private static final int DEFAULT_MAX_RESPONSE_SIZE = 1024 * 1024;
    private static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration DEFAULT_READ_TIMEOUT = Duration.ofSeconds(5);

    private boolean enabled = DEFAULT_ENABLED;
    private @Nullable String clientId;
    private List<String> scopes = new ArrayList<>();
    private boolean allowHttp;
    private boolean allowPrivateAddresses;
    private boolean allowPort;
    private boolean legacyDiscovery = DEFAULT_LEGACY_DISCOVERY;
    private int maxRedirects = DEFAULT_MAX_REDIRECTS;
    private int maxResponseSize = DEFAULT_MAX_RESPONSE_SIZE;
    private Duration connectTimeout = DEFAULT_CONNECT_TIMEOUT;
    private Duration readTimeout = DEFAULT_READ_TIMEOUT;
    private String persistence = PERSISTENCE_COOKIE;

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Whether IndieAuth sign-in is enabled. Default value true.
     *
     * @param enabled Whether IndieAuth sign-in is enabled
     */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    @Override
    public @Nullable String getClientId() {
        return clientId;
    }

    /**
     * The client identifier: the URL of your client metadata document, which the application must serve, for example https://app.example/indieauth/client. A URL without a path gets the path /. Required: without it the IndieAuth login and callback routes are not registered.
     *
     * @param clientId The client identifier
     */
    public void setClientId(@Nullable String clientId) {
        this.clientId = clientId;
    }

    @Override
    public List<String> getScopes() {
        return scopes;
    }

    /**
     * The scopes requested from the authorization server: profile, or profile and email. Default value: none, which identifies the user without profile information.
     *
     * @param scopes The scopes
     */
    public void setScopes(List<String> scopes) {
        this.scopes = scopes;
    }

    @Override
    public boolean isAllowHttp() {
        return allowHttp;
    }

    /**
     * Whether profile URLs, metadata and endpoints may use http instead of https. For development only. Default value false.
     *
     * @param allowHttp Whether http is allowed
     */
    public void setAllowHttp(boolean allowHttp) {
        this.allowHttp = allowHttp;
    }

    @Override
    public boolean isAllowPrivateAddresses() {
        return allowPrivateAddresses;
    }

    /**
     * Whether requests may reach loopback, private, link-local, unique-local and shared (CGNAT) addresses. For development only. Default value false.
     *
     * @param allowPrivateAddresses Whether private addresses are allowed
     */
    public void setAllowPrivateAddresses(boolean allowPrivateAddresses) {
        this.allowPrivateAddresses = allowPrivateAddresses;
    }

    @Override
    public boolean isAllowPort() {
        return allowPort;
    }

    /**
     * Whether a profile URL may contain a port, which the IndieAuth specification forbids. For development only. Default value false.
     *
     * @param allowPort Whether a port is allowed
     */
    public void setAllowPort(boolean allowPort) {
        this.allowPort = allowPort;
    }

    @Override
    public boolean isLegacyDiscovery() {
        return legacyDiscovery;
    }

    /**
     * Whether the authorization endpoint may be discovered from a rel=authorization_endpoint link when the profile URL declares no rel=indieauth-metadata link. Such servers send no issuer, so the iss parameter of the callback is not checked. Default value true.
     *
     * @param legacyDiscovery Whether legacy discovery is enabled
     */
    public void setLegacyDiscovery(boolean legacyDiscovery) {
        this.legacyDiscovery = legacyDiscovery;
    }

    @Override
    public int getMaxRedirects() {
        return maxRedirects;
    }

    /**
     * The maximum number of redirects followed for one request. Must not be negative. Default value 5.
     *
     * @param maxRedirects The maximum number of redirects
     */
    public void setMaxRedirects(int maxRedirects) {
        this.maxRedirects = maxRedirects;
    }

    @Override
    public int getMaxResponseSize() {
        return maxResponseSize;
    }

    /**
     * The maximum size, in bytes, of a response body read from a profile page, a metadata document or an authorization endpoint. Must be positive. Up to 64 responses are held in memory at once. Default value 1048576.
     *
     * @param maxResponseSize The maximum size in bytes
     */
    public void setMaxResponseSize(int maxResponseSize) {
        this.maxResponseSize = maxResponseSize;
    }

    @Override
    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    /**
     * The connect timeout of the requests to profile URLs and authorization servers. A whole login or callback must complete within twice the sum of the connect and read timeouts. Must be positive. Default value 5s.
     *
     * @param connectTimeout The connect timeout
     */
    public void setConnectTimeout(Duration connectTimeout) {
        this.connectTimeout = connectTimeout;
    }

    @Override
    public Duration getReadTimeout() {
        return readTimeout;
    }

    /**
     * The read timeout of each request to profile URLs and authorization servers. A whole login or callback must complete within twice the sum of the connect and read timeouts. Must be positive. Default value 5s.
     *
     * @param readTimeout The read timeout
     */
    public void setReadTimeout(Duration readTimeout) {
        this.readTimeout = readTimeout;
    }

    @Override
    public String getPersistence() {
        return persistence;
    }

    /**
     * Where the profile URL, authorization endpoint and issuer are kept between the login and the callback: cookie or session. Default value cookie.
     *
     * @param persistence cookie or session
     */
    public void setPersistence(String persistence) {
        this.persistence = persistence;
    }
}
