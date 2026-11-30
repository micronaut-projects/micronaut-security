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

import io.micronaut.scheduling.TaskExecutors;
import io.netty.resolver.AddressResolver;
import io.netty.resolver.AddressResolverGroup;
import io.netty.resolver.InetNameResolver;
import io.netty.util.concurrent.EventExecutor;
import io.netty.util.concurrent.Promise;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Singleton;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Function;

/**
 * The address resolver of the IndieAuth HTTP client. It refuses a host name when any of its addresses is blocked
 * (see {@link BlockedAddresses}), unless {@code allow-private-addresses} is set. Checking the resolved addresses, the
 * ones the client connects to, closes the gap a separate lookup before the request would leave to DNS rebinding.
 *
 * <p>Host names are chosen by anonymous users, so the lookups, which block, run on the blocking executor and never on
 * the event loop that Netty calls the resolver on.</p>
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
    private final Executor lookupExecutor;
    private final Lookup lookup;

    @Inject
    IndieAuthAddressResolverGroup(IndieAuthConfiguration configuration,
                                  @Named(TaskExecutors.BLOCKING) ExecutorService blockingExecutor) {
        this(configuration.isAllowPrivateAddresses(), blockingExecutor, host -> List.of(InetAddress.getAllByName(host)));
    }

    /**
     * @param allowPrivateAddresses Whether blocked addresses are allowed
     * @param lookupExecutor Runs the lookups
     * @param lookup Looks the names up
     */
    IndieAuthAddressResolverGroup(boolean allowPrivateAddresses, Executor lookupExecutor, Lookup lookup) {
        this.allowPrivateAddresses = allowPrivateAddresses;
        this.lookupExecutor = lookupExecutor;
        this.lookup = lookup;
    }

    @Override
    protected AddressResolver<InetSocketAddress> newResolver(EventExecutor executor) {
        return new FilteringNameResolver(executor).asAddressResolver();
    }

    @Override
    @PreDestroy
    public void close() {
        super.close();
    }

    /**
     * A blocking lookup of the addresses of a host name.
     */
    @FunctionalInterface
    interface Lookup {

        /**
         * @param host A host name or an IP literal
         * @return The addresses of the host
         * @throws UnknownHostException If the host has no address
         */
        List<InetAddress> lookup(String host) throws UnknownHostException;
    }

    /**
     * A resolved host has a blocked address.
     */
    static final class BlockedAddressException extends UnknownHostException {

        BlockedAddressException(String host) {
            // the message names the host, never the addresses it resolved to
            super("Blocked address for host " + host);
        }
    }

    /**
     * Looks names up on the lookup executor and fails when an address is blocked.
     */
    private final class FilteringNameResolver extends InetNameResolver {

        FilteringNameResolver(EventExecutor executor) {
            super(executor);
        }

        @Override
        protected void doResolve(String inetHost, Promise<InetAddress> promise) {
            resolveAllowed(inetHost, promise, List::getFirst);
        }

        @Override
        protected void doResolveAll(String inetHost, Promise<List<InetAddress>> promise) {
            resolveAllowed(inetHost, promise, addresses -> addresses);
        }

        private <T> void resolveAllowed(String inetHost, Promise<T> promise, Function<List<InetAddress>, T> result) {
            try {
                lookupExecutor.execute(() -> {
                    try {
                        List<InetAddress> addresses = lookup.lookup(inetHost);
                        if (addresses.isEmpty()) {
                            promise.tryFailure(new UnknownHostException(inetHost));
                        } else if (!allowPrivateAddresses && addresses.stream().anyMatch(BlockedAddresses::isBlocked)) {
                            promise.tryFailure(new BlockedAddressException(inetHost));
                        } else {
                            promise.trySuccess(result.apply(addresses));
                        }
                    } catch (UnknownHostException | RuntimeException e) {
                        promise.tryFailure(e);
                    }
                });
            } catch (RejectedExecutionException e) {
                promise.tryFailure(e);
            }
        }
    }
}
