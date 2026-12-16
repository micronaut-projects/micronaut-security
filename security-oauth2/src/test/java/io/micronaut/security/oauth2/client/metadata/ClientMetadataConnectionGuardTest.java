package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.netty.NettyClientCustomizer;
import io.micronaut.http.client.netty.NettyClientCustomizer.ChannelRole;
import io.micronaut.http.netty.channel.ChannelPipelineCustomizer;
import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.DefaultFullHttpRequest;
import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.HttpClientCodec;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.resolver.AddressResolver;
import io.netty.resolver.DefaultAddressResolverGroup;
import io.netty.util.CharsetUtil;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.ImmediateEventExecutor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class ClientMetadataConnectionGuardTest {

    private static final String URL = "http://client.example.org/client-metadata";

    private final ClientMetadataRequests requests = new ClientMetadataRequests();
    private final UnguardedAddressResolverGroup unguarded = new UnguardedAddressResolverGroup();
    private final ClientMetadataAddressResolverGroup resolverGroup = resolverGroup();
    private final NettyClientCustomizer.Registry registry = mock(NettyClientCustomizer.Registry.class);
    private final ClientMetadataConnectionGuard guard = new ClientMetadataConnectionGuard(registry, requests, unguarded, resolverGroup);

    static ClientMetadataConnectionGuard guard() {
        return new ClientMetadataConnectionGuard(mock(NettyClientCustomizer.Registry.class), new ClientMetadataRequests(),
            new UnguardedAddressResolverGroup(), resolverGroup());
    }

    private static ClientMetadataAddressResolverGroup resolverGroup() {
        return new ClientMetadataAddressResolverGroup(host -> List.of(),
            ClientMetadataHttpClientConfigurationPropertiesTest.configuration(false, false, false), Set::of);
    }

    private Bootstrap bootstrap(String host, int port) {
        return new Bootstrap().resolver(unguarded).remoteAddress(host, port);
    }

    @Test
    void registersItself() {
        verify(registry).register(guard);
        assertSame(requests, guard.requests());
        assertEquals(Integer.MAX_VALUE, guard.getOrder());
    }

    @Test
    void ignoresTheConnectionsOfOtherClients() {
        requests.add(HttpRequest.GET(URL));
        Bootstrap bootstrap = bootstrap("client.example.org", 80).resolver(DefaultAddressResolverGroup.INSTANCE);
        assertSame(guard, guard.specializeForBootstrap(bootstrap));
        assertSame(DefaultAddressResolverGroup.INSTANCE, bootstrap.config().resolver());
    }

    @ParameterizedTest
    @CsvSource({"client.example.org, 80, true", "client.example.org, 443, false", "other.example.org, 80, false"})
    void onlyConnectionsForARequestInFlightAreResolved(String host, int port, boolean expected) {
        requests.add(HttpRequest.GET(URL));
        Bootstrap bootstrap = bootstrap(host, port);
        assertEquals(!expected, guard == guard.specializeForBootstrap(bootstrap));
        assertSame(expected ? resolverGroup : unguarded, bootstrap.config().resolver());
    }

    @Test
    void aConnectionWithoutAHostIsNotResolved() {
        requests.add(HttpRequest.GET(URL));
        Bootstrap bootstrap = new Bootstrap().resolver(unguarded).remoteAddress(new SocketAddress() { });
        assertSame(guard, guard.specializeForBootstrap(bootstrap));
        assertSame(unguarded, bootstrap.config().resolver());
    }

    @Test
    void theUnguardedResolverFails() {
        try (AddressResolver<InetSocketAddress> resolver = unguarded.newResolver(ImmediateEventExecutor.INSTANCE)) {
            InetSocketAddress address = InetSocketAddress.createUnresolved("127.0.0.1", 80);
            for (Future<?> future : List.of(resolver.resolve(address), resolver.resolveAll(address))) {
                assertInstanceOf(ClientMetadataAddressResolverGroup.UnavailableHostException.class, future.cause());
            }
        }
    }

    private EmbeddedChannel connection() {
        EmbeddedChannel channel = new EmbeddedChannel();
        MutableHttpRequest<?> request = HttpRequest.GET(URL);
        request.setAttribute(ClientMetadataRequests.CHANNEL, channel);
        requests.add(request);
        channel.pipeline().addLast(ChannelPipelineCustomizer.HANDLER_HTTP_CLIENT_CODEC, new HttpClientCodec());
        NettyClientCustomizer customizer = guard.specializeForBootstrap(bootstrap("client.example.org", 80));
        customizer.onStreamPipelineBuilt(); // not specialized for a channel: nothing to guard
        customizer.specializeForChannel(channel, ChannelRole.CONNECTION).onStreamPipelineBuilt();
        return channel;
    }

    @Test
    void sendsTheRequestWithTheHeadersOfTheClient() {
        EmbeddedChannel channel = connection();
        DefaultFullHttpRequest request = new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/client-metadata");
        request.headers().set("Host", "virtual-host.test").set("Authorization", "fixture").set("Accept", "fixture").set("Connection", "close");
        assertTrue(channel.writeOutbound(request));
        ByteBuf sent = channel.readOutbound();
        assertEquals("GET /client-metadata HTTP/1.1\r\nhost: client.example.org\r\naccept: application/json\r\nconnection: close\r\n\r\n",
            sent.toString(CharsetUtil.US_ASCII));
        sent.release();
    }

    @Test
    void allowsOnlyOneRequestPerConnection() {
        EmbeddedChannel channel = connection();
        try {
            assertTrue(channel.writeOutbound(new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/client-metadata")));
            ByteBuf sent = channel.readOutbound();
            sent.release();

            ChannelFuture second = channel.writeAndFlush(new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/client-metadata"));
            channel.runPendingTasks();
            assertNotNull(second.cause());
            assertFalse(channel.isOpen());
            assertNull(channel.readOutbound());
        } finally {
            channel.finishAndReleaseAll();
        }
    }

    @ParameterizedTest
    @CsvSource({"POST, /client-metadata, ''", "GET, /other, ''", "GET, /client-metadata?a=b, ''", "GET, /client-metadata, body"})
    void closesTheConnectionInsteadOfSendingAnotherRequest(String method, String target, String body) {
        EmbeddedChannel channel = connection();
        ByteBuf content = Unpooled.copiedBuffer(body, CharsetUtil.US_ASCII);
        ChannelFuture future = channel.writeAndFlush(new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.valueOf(method), target, content));
        channel.runPendingTasks();
        assertNotNull(future.cause());
        assertFalse(channel.isOpen());
        assertNull(channel.readOutbound());
        assertEquals(0, body.isEmpty() ? 0 : content.refCnt());
    }

    @Test
    void closesTheConnectionWhenNoRequestIsSentOnIt() {
        EmbeddedChannel channel = connection();
        requests.add(HttpRequest.GET(URL));
        EmbeddedChannel other = new EmbeddedChannel();
        other.pipeline().addLast(ChannelPipelineCustomizer.HANDLER_HTTP_CLIENT_CODEC, new HttpClientCodec());
        guard.specializeForBootstrap(bootstrap("client.example.org", 80)).specializeForChannel(other, ChannelRole.CONNECTION).onStreamPipelineBuilt();
        other.writeAndFlush(new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/client-metadata"));
        other.runPendingTasks();
        assertFalse(other.isOpen());
        assertNull(other.readOutbound());
        assertTrue(channel.isOpen());
    }

    @Test
    void closesTheConnectionInsteadOfSendingARequestWithAStreamedBody() {
        EmbeddedChannel channel = connection();
        channel.writeAndFlush(new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/client-metadata"));
        channel.runPendingTasks();
        assertFalse(channel.isOpen());
        assertNull(channel.readOutbound());
    }

    @Test
    void doesNotSendAnHttpRequestOnATlsConnection() throws Exception {
        EmbeddedChannel channel = connection();
        channel.pipeline().addFirst(SslContextBuilder.forClient().build().newHandler(channel.alloc()));
        channel.writeAndFlush(new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/client-metadata"));
        channel.runPendingTasks();
        assertFalse(channel.isOpen());
    }

    /**
     * For example an HTTP/2 connection, which has no HTTP/1.1 codec.
     */
    @Test
    void closesAConnectionWhichDoesNotUseHttp1() {
        requests.add(HttpRequest.GET(URL));
        Channel channel = new EmbeddedChannel();
        guard.specializeForBootstrap(bootstrap("client.example.org", 80)).specializeForChannel(channel, ChannelRole.CONNECTION).onStreamPipelineBuilt();
        assertFalse(channel.isOpen());
    }

    @Test
    void closesAConnectionItCannotGuard() {
        requests.add(HttpRequest.GET(URL));
        EmbeddedChannel channel = new EmbeddedChannel();
        channel.pipeline().addLast(ChannelPipelineCustomizer.HANDLER_HTTP_CLIENT_CODEC, new HttpClientCodec());
        channel.pipeline().addLast("micronaut-security-oauth2-client-metadata-guard", new HttpClientCodec());
        NettyClientCustomizer customizer = guard.specializeForBootstrap(bootstrap("client.example.org", 80)).specializeForChannel(channel, ChannelRole.CONNECTION);
        assertThrows(RuntimeException.class, customizer::onStreamPipelineBuilt);
        assertFalse(channel.isOpen());
    }
}
