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

import io.micronaut.core.annotation.Internal;
import jakarta.inject.Singleton;

import java.net.InetAddress;
import java.util.Set;

/**
 * {@link ServerLoopbackAddresses} which establishes no address, so that {@code allow-loopback} allows nothing.
 *
 * <p>Section 10.7 of the draft allows loopback addresses only when the server runs on the same loopback address. That
 * requires the addresses every listener of the running HTTP server is bound to, and no API of {@code micronaut-http-server}
 * or {@code micronaut-context} exposes them: {@code micronaut.server.host} is overridden by the listeners of the Netty
 * HTTP server, which can be set in code, and {@code EmbeddedServer} exposes the configured host and the bound ports, not
 * the bound addresses. As the binding cannot be established, no loopback address is allowed.</p>
 *
 * @since 5.6.0
 */
@Internal
@Singleton
final class DefaultServerLoopbackAddresses implements ServerLoopbackAddresses {

    @Override
    public Set<InetAddress> addresses() {
        return Set.of();
    }
}
