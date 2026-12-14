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
import jakarta.annotation.PreDestroy;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

/**
 * The address resolver of the HTTP client which fetches client metadata documents. It fails if any address of the host
 * is forbidden. The client connects to the addresses this resolver returns, and to no other: there is no second lookup
 * a DNS server could answer differently. {@link ClientMetadataConnectionGuard} sets it on the connections of that client.
 *
 * <p>The host is chosen by an unauthenticated user, so lookups, which block, run on a bounded pool of their own, never on
 * the event loop. A lookup is rejected when the pool and its queue are full, and dropped when it waited longer than
 * a request can last.</p>
 *
 * @since 5.6.0
 */
@Internal
@Singleton
@Secondary
@Named(ClientMetadataAddressResolverGroup.NAME)
@Requires(classes = AddressResolverGroup.class)
final class ClientMetadataAddressResolverGroup extends AddressResolverGroup<InetSocketAddress> {

    /**
     * The name of the bean.
     */
    static final String NAME = "micronaut-security-oauth2-client-metadata";

    /**
     * The maximum number of concurrent lookups.
     */
    static final int LOOKUP_THREADS = 16;

    /**
     * The maximum number of lookups waiting for a thread.
     */
    static final int LOOKUP_QUEUE = 64;

    private static final Logger LOG = LoggerFactory.getLogger(ClientMetadataAddressResolverGroup.class);
    private static final long KEEP_ALIVE_SECONDS = 60;

    private final RateLimitedWarning tooManyLookups = new RateLimitedWarning(LOG, "Too many lookups of client metadata document hosts are in progress");
    private final HostLookup hostLookup;
    private final boolean allowLoopback;
    private final ServerLoopbackAddresses serverLoopbackAddresses;
    private final RateLimitedWarning loopbackIgnored = new RateLimitedWarning(LOG,
        "allow-loopback is ignored: the loopback addresses the HTTP server listens on cannot be established");
    private final long maxQueueNanos;
    private final ExecutorService lookupExecutor;

    /**
     * @param hostLookup Looks hosts up
     * @param configuration The configuration
     * @param serverLoopbackAddresses The loopback addresses of the HTTP server
     */
    @Inject
    ClientMetadataAddressResolverGroup(HostLookup hostLookup, ClientMetadataHttpClientConfiguration configuration,
                                       ServerLoopbackAddresses serverLoopbackAddresses) {
        this(hostLookup, configuration, serverLoopbackAddresses, DefaultReactiveClientMetadataHttpClient.REQUEST_TIMEOUT);
    }

    /**
     * @param hostLookup Looks hosts up
     * @param configuration The configuration
     * @param serverLoopbackAddresses The loopback addresses of the HTTP server
     * @param maxQueueTime How long a lookup may wait for a thread
     */
    ClientMetadataAddressResolverGroup(HostLookup hostLookup, ClientMetadataHttpClientConfiguration configuration,
                                       ServerLoopbackAddresses serverLoopbackAddresses, Duration maxQueueTime) {
        this.maxQueueNanos = maxQueueTime.toNanos();
        this.hostLookup = hostLookup;
        this.allowLoopback = configuration.isAllowLoopback();
        this.serverLoopbackAddresses = serverLoopbackAddresses;
        ThreadPoolExecutor executor = new ThreadPoolExecutor(LOOKUP_THREADS, LOOKUP_THREADS, KEEP_ALIVE_SECONDS, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(LOOKUP_QUEUE),
            Thread.ofPlatform().name("oauth2-client-metadata-lookup-", 1).daemon(true).factory(),
            new ThreadPoolExecutor.AbortPolicy());
        executor.allowCoreThreadTimeOut(true);
        this.lookupExecutor = executor;
    }

    @Override
    protected AddressResolver<InetSocketAddress> newResolver(EventExecutor executor) {
        return new VettingNameResolver(executor).asAddressResolver();
    }

    /**
     * Stops the lookup threads.
     */
    @PreDestroy
    void shutdown() {
        close();
        lookupExecutor.shutdownNow();
    }

    /**
     * Section 10.7 of the draft allows loopback addresses only when the server runs on the same loopback address.
     */
    private boolean isForbidden(InetAddress address) {
        if (allowLoopback && address.isLoopbackAddress()) {
            // read when a host is resolved: the server may not have started yet, or may have been restarted
            Set<InetAddress> allowed = serverLoopbackAddresses.addresses();
            if (allowed.contains(address)) {
                return false;
            }
            if (allowed.isEmpty()) {
                loopbackIgnored.log();
            }
        }
        return ForbiddenAddresses.isForbidden(address);
    }

    /**
     * The only failure of the resolver. It does not tell a host which does not exist from one with a forbidden address,
     * and names neither the host nor the address.
     */
    static final class UnavailableHostException extends UnknownHostException {

        UnavailableHostException() {
            super("The host cannot be resolved to addresses which may be fetched");
        }
    }

    private final class VettingNameResolver extends InetNameResolver {

        VettingNameResolver(EventExecutor executor) {
            super(executor);
        }

        @Override
        protected void doResolve(String inetHost, Promise<InetAddress> promise) {
            resolve(inetHost, promise, List::getFirst);
        }

        @Override
        protected void doResolveAll(String inetHost, Promise<List<InetAddress>> promise) {
            resolve(inetHost, promise, Function.identity());
        }

        private <T> void resolve(String host, Promise<T> promise, Function<List<InetAddress>, T> result) {
            long enqueued = System.nanoTime();
            try {
                lookupExecutor.execute(() -> {
                    if (System.nanoTime() - enqueued > maxQueueNanos) {
                        promise.tryFailure(new UnavailableHostException());
                        return;
                    }
                    List<InetAddress> addresses = vettedAddresses(host);
                    if (addresses.isEmpty()) {
                        promise.tryFailure(new UnavailableHostException());
                    } else {
                        promise.trySuccess(result.apply(addresses));
                    }
                });
            } catch (RejectedExecutionException _) {
                tooManyLookups.log();
                promise.tryFailure(new UnavailableHostException());
            }
        }

        private List<InetAddress> vettedAddresses(String host) {
            try {
                List<InetAddress> addresses = hostLookup.lookup(host);
                if (addresses.stream().anyMatch(ClientMetadataAddressResolverGroup.this::isForbidden)) {
                    LOG.debug("The host of a client identifier has a forbidden address");
                    return List.of();
                }
                return addresses;
            } catch (UnknownHostException | RuntimeException _) {
                LOG.debug("The host of a client identifier cannot be resolved");
                return List.of();
            }
        }
    }
}
