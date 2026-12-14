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
import io.micronaut.context.annotation.Secondary;
import io.micronaut.core.annotation.Internal;
import io.netty.resolver.AddressResolver;
import io.netty.resolver.AddressResolverGroup;
import io.netty.resolver.InetNameResolver;
import io.netty.util.concurrent.EventExecutor;
import io.netty.util.concurrent.Promise;
import jakarta.inject.Named;
import jakarta.inject.Singleton;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;

/**
 * The address resolver the HTTP client which fetches client metadata documents is configured with. It resolves nothing:
 * {@link ClientMetadataConnectionGuard} replaces it on the connections it guards, so that no other connection can be made.
 *
 * @since 5.6.0
 */
@Internal
@Singleton
@Secondary
@Named(UnguardedAddressResolverGroup.NAME)
@Requires(classes = AddressResolverGroup.class)
final class UnguardedAddressResolverGroup extends AddressResolverGroup<InetSocketAddress> {

    /**
     * The name of the bean.
     */
    static final String NAME = "micronaut-security-oauth2-client-metadata-unguarded";

    @Override
    protected AddressResolver<InetSocketAddress> newResolver(EventExecutor executor) {
        return new InetNameResolver(executor) {
            @Override
            protected void doResolve(String inetHost, Promise<InetAddress> promise) {
                promise.setFailure(new ClientMetadataAddressResolverGroup.UnavailableHostException());
            }

            @Override
            protected void doResolveAll(String inetHost, Promise<List<InetAddress>> promise) {
                promise.setFailure(new ClientMetadataAddressResolverGroup.UnavailableHostException());
            }
        }.asAddressResolver();
    }
}
