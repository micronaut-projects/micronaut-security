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
import jakarta.inject.Singleton;

import java.net.InetAddress;
import java.util.Set;

/**
 * {@link ServerLoopbackAddresses} without the Netty HTTP server ({@code micronaut-http-server-netty}): the addresses the
 * listeners of another HTTP server are bound to cannot be established, so there is none, and {@code allow-loopback} allows
 * nothing. With the Netty HTTP server, {@link NettyServerLoopbackAddresses} is used.
 *
 * @since 5.6.0
 */
@Internal
@Singleton
@Requires(missingClasses = "io.micronaut.http.server.netty.NettyServerCustomizer")
final class DefaultServerLoopbackAddresses implements ServerLoopbackAddresses {

    @Override
    public Set<InetAddress> addresses() {
        return Set.of();
    }
}
