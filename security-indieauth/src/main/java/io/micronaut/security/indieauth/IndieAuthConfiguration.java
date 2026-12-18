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

import io.micronaut.core.annotation.Experimental;
import io.micronaut.core.util.Toggleable;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.util.List;

/**
 * Configuration of the IndieAuth client.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Experimental
public interface IndieAuthConfiguration extends Toggleable {

    /**
     * The prefix of the IndieAuth configuration.
     */
    String PREFIX = "micronaut.security.indieauth";

    /**
     * The name of the IndieAuth client, used in the login and callback routes.
     */
    String CLIENT_NAME = "indieauth";

    /**
     * The value of {@link #getPersistence()} that keeps the request in a cookie.
     */
    String PERSISTENCE_COOKIE = "cookie";

    /**
     * The value of {@link #getPersistence()} that keeps the request in the HTTP session.
     */
    String PERSISTENCE_SESSION = "session";

    /**
     * Returns the client identifier, the URL of the client metadata document of the application, or {@code null} if it is not set.
     *
     * @return The client identifier, the URL of the client metadata document of the application, or {@code null} if it is not set.
     */
    @Nullable
    String getClientId();

    /**
     * Returns the scopes requested from the authorization server, {@code profile} and {@code email}.
     *
     * @return The scopes requested from the authorization server, {@code profile} and {@code email}.
     */
    List<String> getScopes();

    /**
     * Returns whether profile URLs and endpoints may use {@code http}.
     *
     * @return Whether profile URLs and endpoints may use {@code http}.
     */
    boolean isAllowHttp();

    /**
     * Returns whether requests may reach loopback, private, link-local, unique-local and shared addresses.
     *
     * @return Whether requests may reach loopback, private, link-local, unique-local and shared addresses.
     */
    boolean isAllowPrivateAddresses();

    /**
     * Returns whether a profile URL may contain a port.
     *
     * @return Whether a profile URL may contain a port.
     */
    boolean isAllowPort();

    /**
     * Returns whether the authorization endpoint may be discovered from a {@code rel=authorization_endpoint} link
     * when the profile URL declares no metadata.
     *
     * @return Whether legacy discovery is enabled
     */
    boolean isLegacyDiscovery();

    /**
     * Returns the maximum number of redirects followed for one request.
     *
     * @return The maximum number of redirects followed for one request.
     */
    int getMaxRedirects();

    /**
     * Returns the maximum size, in bytes, of a response body.
     *
     * @return The maximum size, in bytes, of a response body.
     */
    int getMaxResponseSize();

    /**
     * Returns the connect timeout of the outbound requests.
     *
     * @return The connect timeout of the outbound requests.
     */
    Duration getConnectTimeout();

    /**
     * Returns the read timeout of the outbound requests.
     *
     * @return The read timeout of the outbound requests.
     */
    Duration getReadTimeout();

    /**
     * Returns where the request is kept between the login and the callback, {@code cookie} or {@code session}.
     *
     * @return Where the request is kept between the login and the callback, {@code cookie} or {@code session}.
     */
    String getPersistence();
}
