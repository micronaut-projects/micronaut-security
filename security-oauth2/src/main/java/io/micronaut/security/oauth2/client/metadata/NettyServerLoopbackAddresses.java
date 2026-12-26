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
import io.micronaut.context.event.BeanCreatedEvent;
import io.micronaut.context.event.BeanCreatedEventListener;
import io.micronaut.core.annotation.Internal;
import io.micronaut.http.server.netty.NettyServerCustomizer;
import io.netty.channel.Channel;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * {@link ServerLoopbackAddresses} of the Netty HTTP server: the addresses its listeners are bound to, read when they are
 * asked for, if every listener is bound to a loopback address.
 *
 * <p>It registers itself as a {@link NettyServerCustomizer} when the server is created, before it starts, and so is given
 * the channel of every listener, including those set in code, when the server binds it. A channel is forgotten when it is
 * closed, so a stopped server has no address, and a restarted one has the addresses of its new listeners.</p>
 *
 * <p>There is no address when a listener is not bound yet, is bound to the wildcard address or to an address which is not
 * a loopback address, or is not bound to an IP address, such as a UNIX domain socket.</p>
 *
 * <p>This relies on the public {@link NettyServerCustomizer} API, which specializes every listener channel with
 * {@link NettyServerCustomizer.ChannelRole#LISTENER}. It was verified with Micronaut Core 5.2.26.</p>
 *
 * @since 5.6.0
 */
@Internal
@Singleton
@Requires(classes = NettyServerCustomizer.class)
final class NettyServerLoopbackAddresses implements ServerLoopbackAddresses,
    BeanCreatedEventListener<NettyServerCustomizer.Registry>, NettyServerCustomizer {

    private final Set<Channel> listeners = ConcurrentHashMap.newKeySet();

    @Override
    public NettyServerCustomizer.Registry onCreated(BeanCreatedEvent<NettyServerCustomizer.Registry> event) {
        event.getBean().register(this);
        return event.getBean();
    }

    @Override
    public NettyServerCustomizer specializeForChannel(Channel channel, ChannelRole role) {
        if (role == ChannelRole.LISTENER && listeners.add(channel)) {
            channel.closeFuture().addListener(future -> listeners.remove(channel));
        }
        return this;
    }

    @Override
    public Set<InetAddress> addresses() {
        List<Channel> channels = List.copyOf(listeners);
        if (channels.isEmpty()) {
            return Set.of();
        }
        Set<InetAddress> addresses = new HashSet<>();
        for (Channel channel : channels) {
            @Nullable InetAddress address = channel.isActive() ? loopbackAddress(channel.localAddress()) : null;
            if (address == null) {
                return Set.of();
            }
            addresses.add(address);
        }
        return Set.copyOf(addresses);
    }

    private static @Nullable InetAddress loopbackAddress(SocketAddress socketAddress) {
        if (socketAddress instanceof InetSocketAddress inetSocketAddress && !inetSocketAddress.isUnresolved()) {
            InetAddress address = inetSocketAddress.getAddress();
            return address.isLoopbackAddress() && !address.isAnyLocalAddress() ? address : null;
        }
        return null;
    }
}
