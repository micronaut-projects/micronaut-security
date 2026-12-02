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
import io.micronaut.core.annotation.Internal;
import io.micronaut.http.server.HttpServerConfiguration;
import jakarta.inject.Singleton;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Set;

/**
 * {@link ServerLoopbackAddresses} which resolves {@code micronaut.server.host}. Without a host, the server listens on every
 * interface, so there is none. Without the HTTP server, {@link NoServerLoopbackAddresses} is used.
 *
 * @since 5.6.0
 */
@Internal
@Singleton
@Requires(classes = HttpServerConfiguration.class)
final class DefaultServerLoopbackAddresses implements ServerLoopbackAddresses {

    private final HttpServerConfiguration serverConfiguration;

    /**
     * @param serverConfiguration The configuration of the HTTP server
     */
    DefaultServerLoopbackAddresses(HttpServerConfiguration serverConfiguration) {
        this.serverConfiguration = serverConfiguration;
    }

    @Override
    public Set<InetAddress> addresses() {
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
