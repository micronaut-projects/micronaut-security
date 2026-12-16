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
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.order.Ordered;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.netty.NettyClientCustomizer;
import io.micronaut.http.netty.channel.ChannelPipelineCustomizer;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaderValues;
import io.netty.handler.codec.http.HttpHeaders;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.ssl.SslHandler;
import io.netty.util.ReferenceCountUtil;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.channels.ClosedChannelException;

/**
 * Guards the connections of the HTTP client which fetches client metadata documents, after every client filter ran: it
 * checks what is about to be written, whatever the filters of the application did to the request or sent instead of it.
 *
 * <p>A connection is only made to the host and port of a request in flight ({@link ClientMetadataRequests}), through
 * {@link ClientMetadataAddressResolverGroup}. Each connection carries at most one HTTP/1.1 {@code GET} for the validated
 * URL, without a body. The guard replaces its headers and closes the connection on any other write.</p>
 *
 * <p>It recognizes these connections by their {@link UnguardedAddressResolverGroup}, which only the configuration of that
 * client names. That resolver fails, so nothing is sent if this guard is not applied.</p>
 *
 * @since 5.6.0
 */
@Internal
@Singleton
@Requires(classes = NettyClientCustomizer.class)
@Requires(beans = NettyClientCustomizer.Registry.class)
final class ClientMetadataConnectionGuard implements NettyClientCustomizer, Ordered {

    private static final Logger LOG = LoggerFactory.getLogger(ClientMetadataConnectionGuard.class);
    private static final String HANDLER = "micronaut-security-oauth2-client-metadata-guard";

    private final RateLimitedWarning refused = new RateLimitedWarning(LOG,
        "A request for a client metadata document was not sent, as a client filter replaced it by another request");
    private final RateLimitedWarning unchecked = new RateLimitedWarning(LOG,
        "A connection for a client metadata document was closed, as it does not use HTTP/1.1");
    private final ClientMetadataRequests requests;
    private final UnguardedAddressResolverGroup unguarded;
    private final ClientMetadataAddressResolverGroup resolverGroup;

    /**
     * @param registry Registers this customizer with the Netty HTTP clients
     * @param requests The requests in flight
     * @param unguarded The resolver of the connections to guard
     * @param resolverGroup The resolver which replaces it
     */
    ClientMetadataConnectionGuard(NettyClientCustomizer.Registry registry, ClientMetadataRequests requests,
                                  UnguardedAddressResolverGroup unguarded, ClientMetadataAddressResolverGroup resolverGroup) {
        this.requests = requests;
        this.unguarded = unguarded;
        this.resolverGroup = resolverGroup;
        registry.register(this);
    }

    /**
     * @return The requests in flight, which are the only ones this guard lets through
     */
    ClientMetadataRequests requests() {
        return requests;
    }

    /**
     * Runs after the other customizers, so that its handler is the last one before the request is encoded.
     */
    @Override
    public int getOrder() {
        return LOWEST_PRECEDENCE;
    }

    @Override
    public NettyClientCustomizer specializeForBootstrap(Bootstrap bootstrap) {
        if (bootstrap.config().resolver() != unguarded || !(bootstrap.config().remoteAddress() instanceof InetSocketAddress remote)) {
            return this;
        }
        if (!requests.isExpected(remote.getHostString(), remote.getPort())) {
            refused.log();
            return this;
        }
        bootstrap.resolver(resolverGroup);
        return new GuardedConnection(remote, null);
    }

    private final class GuardedConnection implements NettyClientCustomizer {

        private final InetSocketAddress remote;
        private final @Nullable Channel channel;

        private GuardedConnection(InetSocketAddress remote, @Nullable Channel channel) {
            this.remote = remote;
            this.channel = channel;
        }

        @Override
        public NettyClientCustomizer specializeForChannel(Channel newChannel, ChannelRole role) {
            return new GuardedConnection(remote, newChannel);
        }

        @Override
        public void onStreamPipelineBuilt() {
            if (channel != null) {
                if (channel.pipeline().get(ChannelPipelineCustomizer.HANDLER_HTTP_CLIENT_CODEC) == null) {
                    // another protocol than HTTP/1.1, whose requests are not checked
                    unchecked.log();
                    channel.close();
                    return;
                }
                try {
                    channel.pipeline().addAfter(ChannelPipelineCustomizer.HANDLER_HTTP_CLIENT_CODEC, HANDLER, new RequestGuard(remote));
                } catch (RuntimeException e) {
                    // the HTTP client logs the exception and would use the connection
                    channel.close();
                    throw e;
                }
            }
        }
    }

    private final class RequestGuard extends ChannelOutboundHandlerAdapter {

        private final InetSocketAddress remote;
        private boolean writeAttempted;

        private RequestGuard(InetSocketAddress remote) {
            this.remote = remote;
        }

        @Override
        public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) {
            // The guard belongs to one channel and runs on its event loop. Enforce single use even if the client retries.
            boolean firstWrite = !writeAttempted;
            writeAttempted = true;
            if (firstWrite && msg instanceof FullHttpRequest request) {
                URI url = validatedUrl(ctx, request);
                if (url != null) {
                    replaceHeaders(request, url);
                    ctx.write(request, promise);
                    return;
                }
            }
            ReferenceCountUtil.release(msg);
            refused.log();
            // after the HTTP client finished writing: it does not expect to be told of a failure meanwhile
            ctx.executor().execute(() -> {
                promise.tryFailure(new ClosedChannelException());
                ctx.close();
            });
        }

        private @Nullable URI validatedUrl(ChannelHandlerContext ctx, FullHttpRequest request) {
            if (!HttpMethod.GET.equals(request.method()) || request.content().isReadable()) {
                return null;
            }
            boolean secure = ctx.pipeline().get(SslHandler.class) != null;
            return requests.find(ctx.channel(), secure, remote.getHostString(), remote.getPort(), request.uri());
        }

        private static void replaceHeaders(FullHttpRequest request, URI url) {
            HttpHeaders headers = request.headers();
            headers.clear();
            headers.set(HttpHeaderNames.HOST, ClientMetadataRequests.hostHeader(url));
            headers.set(HttpHeaderNames.ACCEPT, MediaType.APPLICATION_JSON);
            headers.set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);
        }
    }
}
