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

import java.net.InetAddress;
import java.util.Set;

/**
 * The loopback addresses every listener of the running HTTP server of the application is bound to, to which
 * {@code allow-loopback} allows to fetch. None if they cannot be established.
 *
 * @since 5.6.0
 */
@Internal
@FunctionalInterface
interface ServerLoopbackAddresses {

    /**
     * @return The addresses of the HTTP server if all of them are loopback addresses, otherwise none
     */
    Set<InetAddress> addresses();
}
