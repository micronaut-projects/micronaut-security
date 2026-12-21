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
import io.netty.util.concurrent.DefaultEventExecutor;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.ImmediateEventExecutor;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The resolver checks the addresses a name resolves to, which closes the DNS rebinding gap, and looks names up off
 * the event loop.
 */
class IndieAuthAddressResolverGroupTest {

    private static final Map<String, List<String>> DNS = Map.of(
        "public.example", List.of("93.184.216.34"),
        "rebinding.example", List.of("10.0.0.1"),
        "mixed.example", List.of("93.184.216.34", "127.0.0.1"),
        "empty.example", List.of());

    /**
     * A lookup answering from {@link #DNS}.
     */
    private static List<InetAddress> fakeDns(String host) throws UnknownHostException {
        List<String> addresses = DNS.get(host);
        if (addresses == null) {
            throw new UnknownHostException(host);
        }
        return addresses.stream().map(InetAddress::ofLiteral).toList();
    }

    private static Future<InetSocketAddress> resolve(boolean allowPrivateAddresses, String host) {
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(allowPrivateAddresses, Runnable::run, IndieAuthAddressResolverGroupTest::fakeDns)) {
            AddressResolver<InetSocketAddress> resolver = group.getResolver(ImmediateEventExecutor.INSTANCE);
            return resolver.resolve(InetSocketAddress.createUnresolved(host, 443));
        }
    }

    private static Future<List<InetSocketAddress>> resolveAll(boolean allowPrivateAddresses, String host) {
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(allowPrivateAddresses, Runnable::run, IndieAuthAddressResolverGroupTest::fakeDns)) {
            return group.getResolver(ImmediateEventExecutor.INSTANCE).resolveAll(InetSocketAddress.createUnresolved(host, 443));
        }
    }

    @Test
    void publicAddressIsResolved() {
        Future<InetSocketAddress> future = resolve(false, "public.example");
        assertTrue(future.isSuccess());
        assertEquals("93.184.216.34", future.getNow().getAddress().getHostAddress());
        assertEquals(1, resolveAll(false, "public.example").getNow().size());
    }

    @Test
    void nameThatResolvesToAPrivateAddressIsRefused() {
        assertFalse(resolve(false, "rebinding.example").isSuccess());
        assertInstanceOf(IndieAuthAddressResolverGroup.BlockedAddressException.class, resolve(false, "rebinding.example").cause());
        assertFalse(resolveAll(false, "rebinding.example").isSuccess());
    }

    @Test
    void nameWithAnyBlockedAddressIsRefused() {
        assertFalse(resolve(false, "mixed.example").isSuccess());
    }

    @Test
    void privateAddressesWhenAllowed() {
        assertTrue(resolve(true, "rebinding.example").isSuccess());
        assertEquals(2, resolveAll(true, "mixed.example").getNow().size());
    }

    @Test
    void unknownAndEmptyNamesFail() {
        assertFalse(resolve(true, "unknown.example").isSuccess());
        assertFalse(resolve(true, "empty.example").isSuccess());
        assertFalse(resolveAll(true, "unknown.example").isSuccess());
    }

    @Test
    void failingLookupOrExecutorFailsTheResolution() {
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(true, Runnable::run, host -> {
            throw new IllegalStateException("lookup failed");
        })) {
            assertInstanceOf(IllegalStateException.class, group.getResolver(ImmediateEventExecutor.INSTANCE)
                .resolve(InetSocketAddress.createUnresolved("public.example", 443)).cause());
        }
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(true, command -> {
            throw new RejectedExecutionException("shut down");
        }, IndieAuthAddressResolverGroupTest::fakeDns)) {
            assertInstanceOf(RejectedExecutionException.class, group.getResolver(ImmediateEventExecutor.INSTANCE)
                .resolve(InetSocketAddress.createUnresolved("public.example", 443)).cause());
        }
    }

    @Test
    void slowLookupDoesNotBlockTheEventLoop() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        ExecutorService lookups = Executors.newSingleThreadExecutor();
        DefaultEventExecutor eventLoop = new DefaultEventExecutor();
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(false, lookups, host -> {
            assertFalse(eventLoop.inEventLoop(), "the lookup runs off the event loop");
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return fakeDns(host);
        })) {
            Future<InetSocketAddress> future = eventLoop.submit(() -> group.getResolver(eventLoop)
                .resolve(InetSocketAddress.createUnresolved("public.example", 443))).get(5, TimeUnit.SECONDS);
            // the event loop returned while the lookup is still running
            assertFalse(future.isDone());
            // and runs other tasks meanwhile
            assertTrue(eventLoop.submit(() -> true).get(5, TimeUnit.SECONDS));
            release.countDown();
            assertTrue(future.await(5, TimeUnit.SECONDS));
            assertTrue(future.isSuccess());
        } finally {
            lookups.shutdownNow();
            eventLoop.shutdownGracefully(0, 0, TimeUnit.SECONDS);
        }
    }

    @Test
    void lookupsRunOnBoundedPlatformThreads() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        List<Thread> lookupThreads = new java.util.concurrent.CopyOnWriteArrayList<>();
        ExecutorService lookups = IndieAuthAddressResolverGroup.newLookupExecutor(1, 1);
        DefaultEventExecutor eventLoop = new DefaultEventExecutor();
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(false, lookups, host -> {
            lookupThreads.add(Thread.currentThread());
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return fakeDns(host);
        })) {
            AddressResolver<InetSocketAddress> resolver = eventLoop.submit(() -> group.getResolver(eventLoop)).get(5, TimeUnit.SECONDS);
            // one lookup runs, one waits, the third is refused at once instead of taking another thread
            Future<InetSocketAddress> running = eventLoop.submit(() -> resolver.resolve(InetSocketAddress.createUnresolved("public.example", 443))).get(5, TimeUnit.SECONDS);
            Future<InetSocketAddress> queued = eventLoop.submit(() -> resolver.resolve(InetSocketAddress.createUnresolved("public.example", 443))).get(5, TimeUnit.SECONDS);
            Future<InetSocketAddress> refused = eventLoop.submit(() -> resolver.resolve(InetSocketAddress.createUnresolved("public.example", 443))).get(5, TimeUnit.SECONDS);
            assertTrue(refused.await(5, TimeUnit.SECONDS));
            assertInstanceOf(RejectedExecutionException.class, refused.cause());
            release.countDown();
            assertTrue(running.await(5, TimeUnit.SECONDS) && running.isSuccess());
            assertTrue(queued.await(5, TimeUnit.SECONDS) && queued.isSuccess());
            Thread lookupThread = lookupThreads.getFirst();
            assertFalse(lookupThread.isVirtual());
            assertTrue(lookupThread.isDaemon());
            assertTrue(lookupThread.getName().startsWith("indieauth-dns-"), lookupThread.getName());
        } finally {
            lookups.shutdownNow();
            eventLoop.shutdownGracefully(0, 0, TimeUnit.SECONDS);
        }
    }

    @Test
    void staleQueuedLookupIsDropped() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger lookupsRun = new java.util.concurrent.atomic.AtomicInteger();
        ExecutorService lookups = IndieAuthAddressResolverGroup.newLookupExecutor(1, 1);
        DefaultEventExecutor eventLoop = new DefaultEventExecutor();
        java.time.Duration maxQueueTime = java.time.Duration.ofSeconds(1);
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(false, maxQueueTime, lookups, host -> {
            lookupsRun.incrementAndGet();
            started.countDown();
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return fakeDns(host);
        }, false)) {
            AddressResolver<InetSocketAddress> resolver = eventLoop.submit(() -> group.getResolver(eventLoop)).get(5, TimeUnit.SECONDS);
            Future<InetSocketAddress> running = eventLoop.submit(() -> resolver.resolve(InetSocketAddress.createUnresolved("public.example", 443))).get(5, TimeUnit.SECONDS);
            // the first lookup holds the only thread before the second one is queued
            assertTrue(started.await(5, TimeUnit.SECONDS), "the first lookup started");
            Future<InetSocketAddress> stale = eventLoop.submit(() -> resolver.resolve(InetSocketAddress.createUnresolved("public.example", 443))).get(5, TimeUnit.SECONDS);
            // a lower bound: the queued lookup is older than the maximum queue time when the thread frees up
            Thread.sleep(maxQueueTime.plusMillis(200));
            release.countDown();
            assertTrue(running.await(5, TimeUnit.SECONDS) && running.isSuccess(), "a lookup that started in time completes");
            assertTrue(stale.await(5, TimeUnit.SECONDS));
            assertInstanceOf(UnknownHostException.class, stale.cause());
            assertEquals(1, lookupsRun.get(), "the stale lookup was not run");
        } finally {
            lookups.shutdownNow();
            eventLoop.shutdownGracefully(0, 0, TimeUnit.SECONDS);
        }
    }

    @Test
    void shuttingTheGroupDownStopsItsLookupThreads() {
        IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(new IndieAuthConfigurationProperties());
        DefaultEventExecutor eventLoop = new DefaultEventExecutor();
        try {
            AddressResolver<InetSocketAddress> resolver = group.getResolver(eventLoop);
            assertTrue(resolver.resolve(InetSocketAddress.createUnresolved("93.184.216.34", 80)).awaitUninterruptibly().isSuccess());
            // an HTTP client that stops closes the group, which must keep working for the other clients
            group.close();
            assertTrue(group.getResolver(eventLoop).resolve(InetSocketAddress.createUnresolved("93.184.216.34", 80)).awaitUninterruptibly().isSuccess());
            group.shutdown();
            // the lookup executor of the group is shut down when the application stops
            assertInstanceOf(RejectedExecutionException.class,
                resolver.resolve(InetSocketAddress.createUnresolved("93.184.216.34", 80)).awaitUninterruptibly().cause());
        } finally {
            eventLoop.shutdownGracefully(0, 0, TimeUnit.SECONDS);
        }
    }

    @Test
    void literalsAreChecked() {
        IndieAuthConfigurationProperties configuration = new IndieAuthConfigurationProperties();
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(configuration)) {
            DefaultEventExecutor eventLoop = new DefaultEventExecutor();
            try {
                AddressResolver<InetSocketAddress> resolver = group.getResolver(eventLoop);
                assertFalse(resolver.resolve(InetSocketAddress.createUnresolved("127.0.0.1", 80)).awaitUninterruptibly().isSuccess());
                assertFalse(resolver.resolve(InetSocketAddress.createUnresolved("169.254.169.254", 80)).awaitUninterruptibly().isSuccess());
                assertTrue(resolver.resolve(InetSocketAddress.createUnresolved("93.184.216.34", 80)).awaitUninterruptibly().isSuccess());
            } finally {
                eventLoop.shutdownGracefully(0, 0, TimeUnit.SECONDS);
            }
        }
    }
}
