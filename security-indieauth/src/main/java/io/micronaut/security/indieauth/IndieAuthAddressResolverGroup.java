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
import io.netty.resolver.InetNameResolver;
import io.netty.util.concurrent.EventExecutor;
import io.netty.util.concurrent.Promise;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

/**
 * The address resolver of the IndieAuth HTTP client. It refuses a host name when any of its addresses is blocked
 * (see {@link BlockedAddresses}), unless {@code allow-private-addresses} is set. Checking the resolved addresses, the
 * ones the client connects to, closes the gap a separate lookup before the request would leave to DNS rebinding.
 *
 * <p>Host names are chosen by anonymous users, so the lookups, which block, run on a small pool of platform threads of
 * their own, never on the event loop that Netty calls the resolver on, and never on the application's blocking
 * executor: a name server that never answers holds a thread until the operating system gives up, and with virtual
 * threads it would also pin a carrier thread of the whole application. When every lookup thread is busy and the queue
 * is full, a resolution fails at once. A lookup that waited in the queue longer than the connect timeout, or whose
 * connection was abandoned, is dropped without being run.</p>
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

    /**
     * The number of concurrent lookups.
     */
    static final int LOOKUP_THREADS = 16;

    /**
     * The number of lookups waiting for a thread, beyond which resolutions fail.
     */
    static final int LOOKUP_QUEUE = 64;

    private static final Duration LOOKUP_THREAD_KEEP_ALIVE = Duration.ofSeconds(60);

    private final boolean allowPrivateAddresses;
    private final long maxQueueNanos;
    private final Executor lookupExecutor;
    private final Lookup lookup;
    private final @Nullable ExecutorService ownedExecutor;

    @Inject
    IndieAuthAddressResolverGroup(IndieAuthConfiguration configuration) {
        this(configuration.isAllowPrivateAddresses(), configuration.getConnectTimeout(),
            newLookupExecutor(LOOKUP_THREADS, LOOKUP_QUEUE), host -> List.of(InetAddress.getAllByName(host)), true);
    }

    /**
     * @param allowPrivateAddresses Whether blocked addresses are allowed
     * @param lookupExecutor Runs the lookups
     * @param lookup Looks the names up
     */
    IndieAuthAddressResolverGroup(boolean allowPrivateAddresses, Executor lookupExecutor, Lookup lookup) {
        this(allowPrivateAddresses, Duration.ofMinutes(1), lookupExecutor, lookup, false);
    }

    /**
     * @param allowPrivateAddresses Whether blocked addresses are allowed
     * @param maxQueueTime How long a lookup may wait for a thread before it is dropped
     * @param lookupExecutor Runs the lookups
     * @param lookup Looks the names up
     * @param owned Whether the group shuts the executor down
     */
    IndieAuthAddressResolverGroup(boolean allowPrivateAddresses, Duration maxQueueTime, Executor lookupExecutor, Lookup lookup, boolean owned) {
        this.allowPrivateAddresses = allowPrivateAddresses;
        this.maxQueueNanos = maxQueueTime.toNanos();
        this.lookupExecutor = lookupExecutor;
        this.lookup = lookup;
        this.ownedExecutor = owned && lookupExecutor instanceof ExecutorService executorService ? executorService : null;
    }

    /**
     * @param threads The maximum number of lookup threads
     * @param queue The maximum number of waiting lookups
     * @return A bounded executor of daemon platform threads that rejects lookups when it is full
     */
    static ExecutorService newLookupExecutor(int threads, int queue) {
        AtomicInteger counter = new AtomicInteger();
        ThreadPoolExecutor executor = new ThreadPoolExecutor(threads, threads,
            LOOKUP_THREAD_KEEP_ALIVE.toMillis(), TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(queue),
            runnable -> Thread.ofPlatform().name("indieauth-dns-" + counter.incrementAndGet()).daemon(true).unstarted(runnable),
            new ThreadPoolExecutor.AbortPolicy());
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }

    @Override
    protected AddressResolver<InetSocketAddress> newResolver(EventExecutor executor) {
        return new FilteringNameResolver(executor).asAddressResolver();
    }

    /**
     * Closes the resolvers and stops the lookup threads when the application stops. Not {@link #close()}: every HTTP
     * client that uses the group closes it when the client stops, and the group must keep working for the others.
     */
    @PreDestroy
    void shutdown() {
        close();
        if (ownedExecutor != null) {
            ownedExecutor.shutdownNow();
        }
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
            long enqueued = System.nanoTime();
            try {
                lookupExecutor.execute(() -> {
                    if (promise.isDone() || System.nanoTime() - enqueued > maxQueueNanos) {
                        // the connection gave up already, or waited longer than it would: drop the lookup
                        promise.tryFailure(new UnknownHostException("The lookup of " + inetHost + " waited too long"));
                        return;
                    }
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
