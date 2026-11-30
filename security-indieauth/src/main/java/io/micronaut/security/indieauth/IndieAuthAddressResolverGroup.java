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

import io.netty.resolver.AddressResolver;
import io.netty.resolver.AddressResolverGroup;
import io.netty.resolver.DefaultNameResolver;
import io.netty.resolver.InetNameResolver;
import io.netty.resolver.NameResolver;
import io.netty.util.concurrent.EventExecutor;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.Promise;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Singleton;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.function.Function;

/**
 * The address resolver of the IndieAuth HTTP client. It refuses a host name when any of its addresses is blocked
 * (see {@link BlockedAddresses}), unless {@code allow-private-addresses} is set. Checking the resolved addresses, the
 * ones the client connects to, closes the gap a separate lookup before the request would leave to DNS rebinding.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
@Named(IndieAuthAddressResolverGroup.NAME)
final class IndieAuthAddressResolverGroup extends AddressResolverGroup<InetSocketAddress> {

    /**
     * The bean name of the resolver group.
     */
    static final String NAME = "indieauth";

    private final boolean allowPrivateAddresses;
    private final Function<EventExecutor, NameResolver<InetAddress>> delegateFactory;

    @Inject
    IndieAuthAddressResolverGroup(IndieAuthConfiguration configuration) {
        this(configuration.isAllowPrivateAddresses(), DefaultNameResolver::new);
    }

    /**
     * @param allowPrivateAddresses Whether blocked addresses are allowed
     * @param delegateFactory Creates the resolver that looks the names up
     */
    IndieAuthAddressResolverGroup(boolean allowPrivateAddresses,
                                  Function<EventExecutor, NameResolver<InetAddress>> delegateFactory) {
        this.allowPrivateAddresses = allowPrivateAddresses;
        this.delegateFactory = delegateFactory;
    }

    @Override
    protected AddressResolver<InetSocketAddress> newResolver(EventExecutor executor) {
        return new FilteringNameResolver(executor, delegateFactory.apply(executor), allowPrivateAddresses).asAddressResolver();
    }

    @Override
    @PreDestroy
    public void close() {
        super.close();
    }

    /**
     * Resolves through a delegate and fails when an address is blocked.
     */
    private static final class FilteringNameResolver extends InetNameResolver {

        private final NameResolver<InetAddress> delegate;
        private final boolean allowPrivateAddresses;

        FilteringNameResolver(EventExecutor executor, NameResolver<InetAddress> delegate, boolean allowPrivateAddresses) {
            super(executor);
            this.delegate = delegate;
            this.allowPrivateAddresses = allowPrivateAddresses;
        }

        @Override
        protected void doResolve(String inetHost, Promise<InetAddress> promise) {
            resolveAllowed(inetHost).addListener((Future<List<InetAddress>> future) -> {
                if (future.isSuccess()) {
                    promise.trySuccess(future.getNow().getFirst());
                } else {
                    promise.tryFailure(future.cause());
                }
            });
        }

        @Override
        protected void doResolveAll(String inetHost, Promise<List<InetAddress>> promise) {
            resolveAllowed(inetHost).addListener((Future<List<InetAddress>> future) -> {
                if (future.isSuccess()) {
                    promise.trySuccess(future.getNow());
                } else {
                    promise.tryFailure(future.cause());
                }
            });
        }

        private Future<List<InetAddress>> resolveAllowed(String inetHost) {
            Promise<List<InetAddress>> result = executor().newPromise();
            delegate.resolveAll(inetHost).addListener((Future<List<InetAddress>> future) -> {
                if (!future.isSuccess()) {
                    result.tryFailure(future.cause());
                } else if (future.getNow().isEmpty()) {
                    result.tryFailure(new UnknownHostException(inetHost));
                } else if (!allowPrivateAddresses && future.getNow().stream().anyMatch(BlockedAddresses::isBlocked)) {
                    // the message names the host, never the addresses it resolved to
                    result.tryFailure(new UnknownHostException("Blocked address for host " + inetHost));
                } else {
                    result.trySuccess(future.getNow());
                }
            });
            return result;
        }

        @Override
        public void close() {
            delegate.close();
        }
    }
}
