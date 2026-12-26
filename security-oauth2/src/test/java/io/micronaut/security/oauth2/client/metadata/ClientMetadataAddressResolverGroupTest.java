package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.security.oauth2.client.metadata.ClientMetadataAddressResolverGroup.UnavailableHostException;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.netty.resolver.AddressResolver;
import io.netty.util.concurrent.DefaultEventExecutor;
import io.netty.util.concurrent.Future;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Timeout(30)
class ClientMetadataAddressResolverGroupTest {

    private static final InetSocketAddress HOST = InetSocketAddress.createUnresolved("client.test", 443);

    private final DefaultEventExecutor eventLoop = new DefaultEventExecutor();
    private ClientMetadataAddressResolverGroup group;

    @AfterEach
    void cleanup() {
        group.shutdown();
        eventLoop.shutdownGracefully(0, 0, TimeUnit.SECONDS);
    }

    private AddressResolver<InetSocketAddress> resolver(HostLookup lookup, boolean allowLoopback) {
        return resolver(lookup, allowLoopback, "127.0.0.1", "::1");
    }

    private AddressResolver<InetSocketAddress> resolver(HostLookup lookup, boolean allowLoopback, String... serverAddresses) {
        group = new ClientMetadataAddressResolverGroup(lookup, ClientMetadataHttpClientConfigurationPropertiesTest.configuration(false, false, allowLoopback),
            () -> Stream.of(serverAddresses).map(InetAddress::ofLiteral).collect(Collectors.toSet()));
        return group.getResolver(eventLoop);
    }

    private static HostLookup answers(String... addresses) {
        return host -> Stream.of(addresses).map(InetAddress::ofLiteral).toList();
    }

    private static void assertUnavailable(Future<?> future) {
        assertTrue(future.awaitUninterruptibly(5, TimeUnit.SECONDS));
        assertEquals("The host cannot be resolved to addresses which may be fetched",
            assertInstanceOf(UnavailableHostException.class, future.cause()).getMessage());
        assertNull(future.cause().getCause());
    }

    @Test
    void resolvesToTheVettedAddresses() {
        AddressResolver<InetSocketAddress> resolver = resolver(answers("8.8.8.8", "2001:4860:4860::8888"), false);
        assertEquals(new InetSocketAddress(InetAddress.ofLiteral("8.8.8.8"), 443), resolver.resolve(HOST).awaitUninterruptibly().getNow());
        assertEquals(2, resolver.resolveAll(HOST).awaitUninterruptibly().getNow().size());
    }

    @ParameterizedTest
    @CsvSource({"8.8.8.8,10.0.0.1", "10.0.0.1,8.8.8.8", "8.8.8.8,::1", "2001:4860:4860::8888,127.0.0.1", "8.8.8.8,fd00::1"})
    void failsIfAnyAddressIsForbidden(String first, String second) {
        AddressResolver<InetSocketAddress> resolver = resolver(answers(first, second), false);
        assertUnavailable(resolver.resolve(HOST));
        assertUnavailable(resolver.resolveAll(HOST));
    }

    @Test
    void theLoopbackOptOutStillRejectsAMixWithPrivateAddresses() {
        AddressResolver<InetSocketAddress> resolver = resolver(answers("127.0.0.1", "10.0.0.1"), true);
        assertUnavailable(resolver.resolve(HOST));
    }

    @Test
    void theLoopbackOptOutAllowsLoopback() {
        AddressResolver<InetSocketAddress> resolver = resolver(answers("127.0.0.1", "::1"), true);
        assertEquals(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 443), resolver.resolve(HOST).awaitUninterruptibly().getNow());
    }

    /**
     * Section 10.7 of the draft: only the loopback address the server runs on.
     */
    @Test
    void theLoopbackOptOutAllowsOnlyTheAddressesOfTheServer() {
        assertUnavailable(resolver(answers("127.0.0.2"), true, "127.0.0.1").resolve(HOST));
        group.shutdown();
        assertUnavailable(resolver(answers("::1"), true, "127.0.0.1").resolve(HOST));
        group.shutdown();
        assertUnavailable(resolver(answers("127.0.0.1"), true, "::1").resolve(HOST));
        group.shutdown();
        assertEquals(new InetSocketAddress(InetAddress.ofLiteral("::1"), 443), resolver(answers("::1"), true, "::1").resolve(HOST).awaitUninterruptibly().getNow());
    }

    /**
     * The server may start, stop or restart after the resolver was created.
     */
    @Test
    void readsTheAddressesOfTheServerWhenItResolves() {
        Set<InetAddress> serverAddresses = new java.util.concurrent.CopyOnWriteArraySet<>();
        group = new ClientMetadataAddressResolverGroup(answers("127.0.0.1"), ClientMetadataHttpClientConfigurationPropertiesTest.configuration(false, false, true),
            () -> Set.copyOf(serverAddresses));
        AddressResolver<InetSocketAddress> resolver = group.getResolver(eventLoop);
        assertUnavailable(resolver.resolve(HOST));
        serverAddresses.add(InetAddress.ofLiteral("127.0.0.1"));
        assertEquals(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 443), resolver.resolve(HOST).awaitUninterruptibly().getNow());
        serverAddresses.clear();
        assertUnavailable(resolver.resolve(HOST));
    }

    @Test
    void withoutTheOptOutTheAddressOfTheServerIsForbidden() {
        assertUnavailable(resolver(answers("127.0.0.1"), false, "127.0.0.1").resolve(HOST));
    }

    @Test
    void theLoopbackOptOutIsIgnoredWithoutALoopbackServer() {
        Logger logger = (Logger) LoggerFactory.getLogger(ClientMetadataAddressResolverGroup.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            AddressResolver<InetSocketAddress> resolver = resolver(answers("127.0.0.1"), true, new String[0]);
            assertUnavailable(resolver.resolve(HOST));
            assertUnavailable(resolver.resolve(HOST));
            group.shutdown();
            assertUnavailable(resolver(answers("127.0.0.1"), false, new String[0]).resolve(HOST));
            group.shutdown();
            assertUnavailable(resolver(answers("10.0.0.1"), true, new String[0]).resolve(HOST));
        } finally {
            logger.detachAppender(appender);
        }
        assertEquals(List.of("allow-loopback is ignored: the loopback addresses the HTTP server listens on cannot be established"),
            appender.list.stream().filter(event -> event.getLevel() == Level.WARN).map(ILoggingEvent::getFormattedMessage).toList());
    }

    /**
     * Every failure looks the same, so that it does not reveal which internal hosts exist.
     */
    @Test
    void everyFailureLooksTheSame() {
        AtomicInteger calls = new AtomicInteger();
        AddressResolver<InetSocketAddress> resolver = resolver(host -> switch (calls.getAndIncrement()) {
            case 0 -> throw new UnknownHostException("secret.internal");
            case 1 -> throw new IllegalArgumentException("secret");
            case 2 -> List.of();
            default -> List.of(InetAddress.ofLiteral("10.1.2.3"));
        }, false);
        for (int i = 0; i < 4; i++) {
            assertUnavailable(resolver.resolve(HOST));
        }
    }

    @Test
    void ipLiteralsAreVettedToo() {
        AddressResolver<InetSocketAddress> resolver = resolver(new DefaultHostLookup(), false);
        for (String literal : List.of("127.0.0.1", "2130706433", "0.0.0.0", "[::1]", "::1", "[::ffff:127.0.0.1]", "localhost", "localhost.", "0x7f000001", "10.1", "169.254.169.254")) {
            assertUnavailable(resolver.resolve(InetSocketAddress.createUnresolved(literal, 443)));
        }
    }

    @Test
    void looksUpOffTheEventLoop() {
        AtomicReference<Thread> lookupThread = new AtomicReference<>();
        AddressResolver<InetSocketAddress> resolver = resolver(host -> {
            lookupThread.set(Thread.currentThread());
            return List.of(InetAddress.ofLiteral("8.8.8.8"));
        }, false);
        resolver.resolve(HOST).awaitUninterruptibly();
        assertFalse(eventLoop.inEventLoop(lookupThread.get()));
        assertTrue(lookupThread.get().getName().startsWith("oauth2-client-metadata-lookup-"));
        assertTrue(lookupThread.get().isDaemon());
    }

    @Test
    void rejectsLookupsBeyondThePoolAndItsQueue() throws InterruptedException {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch started = new CountDownLatch(ClientMetadataAddressResolverGroup.LOOKUP_THREADS);
        AtomicInteger lookups = new AtomicInteger();
        AddressResolver<InetSocketAddress> resolver = resolver(host -> {
            lookups.incrementAndGet();
            started.countDown();
            try {
                release.await();
            } catch (InterruptedException _) {
                Thread.currentThread().interrupt();
            }
            return List.of(InetAddress.ofLiteral("8.8.8.8"));
        }, false);
        for (int i = 0; i < ClientMetadataAddressResolverGroup.LOOKUP_THREADS; i++) {
            resolver.resolve(HOST);
        }
        assertTrue(started.await(5, TimeUnit.SECONDS));
        List<Future<InetSocketAddress>> queued = new ArrayList<>();
        for (int i = 0; i < ClientMetadataAddressResolverGroup.LOOKUP_QUEUE; i++) {
            queued.add(resolver.resolve(HOST));
        }
        Logger logger = (Logger) LoggerFactory.getLogger(ClientMetadataAddressResolverGroup.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            for (int i = 0; i < 10; i++) {
                assertUnavailable(resolver.resolve(HOST));
            }
        } finally {
            logger.detachAppender(appender);
        }
        // the warning is not logged for every rejected lookup
        assertEquals(1, appender.list.stream().filter(event -> event.getLevel() == Level.WARN).count());
        assertFalse(queued.getLast().isDone());

        release.countDown();
        for (Future<InetSocketAddress> lookup : queued) {
            assertTrue(lookup.awaitUninterruptibly(5, TimeUnit.SECONDS));
            assertTrue(lookup.isSuccess());
        }
        assertEquals(ClientMetadataAddressResolverGroup.LOOKUP_THREADS + ClientMetadataAddressResolverGroup.LOOKUP_QUEUE, lookups.get());
    }

    @Test
    void dropsLookupsWhichWaitedTooLong() {
        AtomicInteger lookups = new AtomicInteger();
        group = new ClientMetadataAddressResolverGroup(host -> {
            lookups.incrementAndGet();
            return List.of(InetAddress.ofLiteral("8.8.8.8"));
        }, ClientMetadataHttpClientConfigurationPropertiesTest.configuration(false, false, false), Set::of, Duration.ofNanos(-1));
        assertUnavailable(group.getResolver(eventLoop).resolve(HOST));
        assertEquals(0, lookups.get());
    }

    /**
     * An HTTP client closes its resolver group when it stops.
     */
    @Test
    void keepsWorkingAfterClose() {
        resolver(answers("8.8.8.8"), false);
        group.close();
        assertTrue(group.getResolver(eventLoop).resolve(HOST).awaitUninterruptibly().isSuccess());
        group.shutdown();
        assertUnavailable(group.getResolver(eventLoop).resolve(HOST));
    }
}
