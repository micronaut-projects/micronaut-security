package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

import java.net.InetAddress;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Stands in for an HTTP server whose listeners are known to be bound to the loopback addresses of
 * {@code test.loopback-server}, which the default {@link ServerLoopbackAddresses} cannot establish.
 */
@Requires(property = "test.loopback-server")
@Replaces(DefaultServerLoopbackAddresses.class)
@Singleton
class LoopbackServer implements ServerLoopbackAddresses {

    private final Set<InetAddress> addresses;

    LoopbackServer(@Property(name = "test.loopback-server") String addresses) {
        this.addresses = Stream.of(addresses.split(",")).map(InetAddress::ofLiteral).collect(java.util.stream.Collectors.toSet());
    }

    @Override
    public Set<InetAddress> addresses() {
        return addresses;
    }
}
