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

import io.micronaut.context.annotation.Requires;
import io.micronaut.context.env.Environment;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.value.PropertyResolver;
import io.micronaut.http.server.HttpServerConfiguration;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Set;

/**
 * {@link ServerLoopbackAddresses} which resolves {@code micronaut.server.host}. Without a host, the server listens on every
 * interface, so there is none. Without the HTTP server, {@link NoServerLoopbackAddresses} is used.
 *
 * <p>Explicit listeners of the Netty HTTP server ({@code micronaut.server.netty.listeners}) take precedence over
 * {@code micronaut.server.host}, so with any of them configured the addresses the server listens on are not established,
 * and there is none. Listeners set programmatically, without configuration, are not seen.</p>
 *
 * @since 5.6.0
 */
@Internal
@Singleton
@Requires(classes = HttpServerConfiguration.class)
final class DefaultServerLoopbackAddresses implements ServerLoopbackAddresses {

    /**
     * The configuration of the explicit listeners of the Netty HTTP server.
     */
    static final String NETTY_LISTENERS = "micronaut.server.netty.listeners";

    private final HttpServerConfiguration serverConfiguration;
    private final PropertyResolver propertyResolver;

    /**
     * @param serverConfiguration The configuration of the HTTP server
     * @param environment The environment
     */
    @Inject
    DefaultServerLoopbackAddresses(HttpServerConfiguration serverConfiguration, Environment environment) {
        this(serverConfiguration, (PropertyResolver) environment);
    }

    /**
     * @param serverConfiguration The configuration of the HTTP server
     * @param propertyResolver Resolves the configuration of the listeners
     */
    DefaultServerLoopbackAddresses(HttpServerConfiguration serverConfiguration, PropertyResolver propertyResolver) {
        this.serverConfiguration = serverConfiguration;
        this.propertyResolver = propertyResolver;
    }

    @Override
    public Set<InetAddress> addresses() {
        if (propertyResolver.containsProperties(NETTY_LISTENERS)) {
            return Set.of();
        }
        return serverConfiguration.getHost().map(DefaultServerLoopbackAddresses::loopbackAddresses).orElse(Set.of());
    }

    /**
     * @param host The host the HTTP server listens on
     * @return Its addresses if all of them are loopback addresses, otherwise none
     */
    static Set<InetAddress> loopbackAddresses(String host) {
        try {
            return loopbackOnly(List.of(InetAddress.getAllByName(host)));
        } catch (UnknownHostException _) {
            return Set.of();
        }
    }

    /**
     * @param addresses The addresses of the host the HTTP server listens on
     * @return The addresses if all of them are loopback addresses, otherwise none
     */
    static Set<InetAddress> loopbackOnly(List<InetAddress> addresses) {
        return addresses.stream().allMatch(InetAddress::isLoopbackAddress) ? Set.copyOf(addresses) : Set.of();
    }
}
