package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.BeanCreatedEvent;
import io.micronaut.context.event.BeanCreatedEventListener;
import io.micronaut.http.server.netty.configuration.NettyHttpServerConfiguration;
import io.micronaut.http.server.netty.configuration.NettyHttpServerConfiguration.NettyListenerConfiguration;
import io.micronaut.http.server.netty.NettyServerCustomizer;
import io.micronaut.runtime.server.EmbeddedServer;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.UnixDomainSocketAddress;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The addresses the listeners of a running Netty HTTP server are actually bound to.
 */
class NettyServerLoopbackAddressesTest {

    private static final InetAddress IPV4_LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
    private static final InetAddress IPV6_LOOPBACK = InetAddress.ofLiteral("::1");

    private static Set<InetAddress> runningServer(Map<String, Object> configuration) {
        Map<String, Object> config = new HashMap<>(configuration);
        config.put("spec.name", "NettyServerLoopbackAddressesTest");
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config)) {
            assertTrue(server.isRunning());
            ServerLoopbackAddresses addresses = server.getApplicationContext().getBean(ServerLoopbackAddresses.class);
            assertInstanceOf(NettyServerLoopbackAddresses.class, addresses);
            return addresses.addresses();
        }
    }

    @Test
    void theLoopbackAddressTheServerIsBoundTo() {
        assertEquals(Set.of(IPV4_LOOPBACK), runningServer(Map.of("micronaut.server.host", "127.0.0.1")));
    }

    @Test
    void anIpv6LoopbackAddress() {
        assertEquals(Set.of(IPV6_LOOPBACK), runningServer(Map.of("micronaut.server.host", "::1")));
    }

    /**
     * Without a host, the server listens on every interface.
     */
    @Test
    void noneForTheWildcardAddress() {
        assertEquals(Set.of(), runningServer(Map.of()));
        assertEquals(Set.of(), runningServer(Map.of("micronaut.server.host", "0.0.0.0")));
    }

    /**
     * A listener set in code takes precedence over micronaut.server.host.
     */
    @Test
    void followsAListenerSetInCode() {
        assertEquals(Set.of(), runningServer(Map.of("micronaut.server.host", "127.0.0.1", "test.listeners-in-code", "0.0.0.0")));
        assertEquals(Set.of(IPV6_LOOPBACK), runningServer(Map.of("micronaut.server.host", "127.0.0.1", "test.listeners-in-code", "::1")));
    }

    /**
     * A configured listener takes precedence over micronaut.server.host too.
     */
    @Test
    void followsAConfiguredListener() {
        assertEquals(Set.of(IPV6_LOOPBACK), runningServer(Map.of(
            "micronaut.server.host", "127.0.0.1",
            "micronaut.server.netty.listeners.a.host", "::1",
            "micronaut.server.netty.listeners.a.port", "-1")));
        assertEquals(Set.of(), runningServer(Map.of(
            "micronaut.server.host", "127.0.0.1",
            "micronaut.server.netty.listeners.a.host", "0.0.0.0",
            "micronaut.server.netty.listeners.a.port", "-1")));
    }

    @Test
    void allTheLoopbackAddressesOfSeveralListeners() {
        assertEquals(Set.of(IPV4_LOOPBACK, IPV6_LOOPBACK), runningServer(Map.of("test.listeners-in-code", "127.0.0.1,::1")));
    }

    @Test
    void noneIfOneOfSeveralListenersIsNotOnALoopbackAddress() {
        assertEquals(Set.of(), runningServer(Map.of("test.listeners-in-code", "127.0.0.1,0.0.0.0")));
    }

    /**
     * The addresses are read when they are asked for.
     */
    @Test
    void noneBeforeTheServerStartsOrAfterItStops() {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of("spec.name", "NettyServerLoopbackAddressesTest", "micronaut.server.host", "127.0.0.1"))) {
            ServerLoopbackAddresses addresses = ctx.getBean(ServerLoopbackAddresses.class);
            assertEquals(Set.of(), addresses.addresses());
            EmbeddedServer server = ctx.getBean(EmbeddedServer.class);
            assertEquals(Set.of(), addresses.addresses());
            server.start();
            assertEquals(Set.of(IPV4_LOOPBACK), addresses.addresses());
            server.stop();
            assertEquals(Set.of(), addresses.addresses());
            server.start();
            assertEquals(Set.of(IPV4_LOOPBACK), addresses.addresses());
            server.stop();
        }
    }

    @Test
    void onlyListenerChannelsAreRecorded() {
        NettyServerLoopbackAddresses loopbackAddresses = new NettyServerLoopbackAddresses();
        Channel listener = channel(true, new InetSocketAddress(IPV4_LOOPBACK, 8080));
        loopbackAddresses.specializeForChannel(listener, NettyServerCustomizer.ChannelRole.LISTENER);
        assertEquals(Set.of(IPV4_LOOPBACK), loopbackAddresses.addresses());
        // a connection, with an address which is not a loopback address, is not a listener
        loopbackAddresses.specializeForChannel(channel(true, new InetSocketAddress(InetAddress.ofLiteral("10.0.0.1"), 50000)),
            NettyServerCustomizer.ChannelRole.CONNECTION);
        assertEquals(Set.of(IPV4_LOOPBACK), loopbackAddresses.addresses());
    }

    /**
     * A listener which is not active, for example being closed, is not bound.
     */
    @Test
    void noneIfAListenerIsNotActive() {
        NettyServerLoopbackAddresses loopbackAddresses = new NettyServerLoopbackAddresses();
        loopbackAddresses.specializeForChannel(channel(false, new InetSocketAddress(IPV4_LOOPBACK, 8080)), NettyServerCustomizer.ChannelRole.LISTENER);
        assertEquals(Set.of(), loopbackAddresses.addresses());
    }

    @Test
    void noneIfAListenerIsNotBoundToAnIpAddress() {
        NettyServerLoopbackAddresses loopbackAddresses = new NettyServerLoopbackAddresses();
        loopbackAddresses.specializeForChannel(channel(true, new InetSocketAddress(IPV4_LOOPBACK, 8080)), NettyServerCustomizer.ChannelRole.LISTENER);
        loopbackAddresses.specializeForChannel(channel(true, UnixDomainSocketAddress.of("/tmp/server.sock")), NettyServerCustomizer.ChannelRole.LISTENER);
        assertEquals(Set.of(), loopbackAddresses.addresses());
        NettyServerLoopbackAddresses unresolved = new NettyServerLoopbackAddresses();
        unresolved.specializeForChannel(channel(true, InetSocketAddress.createUnresolved("localhost", 8080)), NettyServerCustomizer.ChannelRole.LISTENER);
        assertEquals(Set.of(), unresolved.addresses());
    }

    private static Channel channel(boolean active, SocketAddress localAddress) {
        Channel channel = mock(Channel.class);
        when(channel.isActive()).thenReturn(active);
        when(channel.localAddress()).thenReturn(localAddress);
        when(channel.closeFuture()).thenReturn(mock(ChannelFuture.class));
        return channel;
    }

    @Requires(property = "test.listeners-in-code")
    @Requires(property = "spec.name", value = "NettyServerLoopbackAddressesTest")
    @Singleton
    static class ListenersInCode implements BeanCreatedEventListener<NettyHttpServerConfiguration> {
        private final List<String> hosts;

        ListenersInCode(@Property(name = "test.listeners-in-code") List<String> hosts) {
            this.hosts = hosts;
        }

        @Override
        public NettyHttpServerConfiguration onCreated(BeanCreatedEvent<NettyHttpServerConfiguration> event) {
            event.getBean().setListeners(hosts.stream().map(host -> NettyListenerConfiguration.createTcp(host, -1, false, null, null)).toList());
            return event.getBean();
        }
    }
}
