package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.core.value.MapPropertyResolver;
import io.micronaut.http.server.HttpServerConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * Only IP literals and localhost, which need no name server.
 */
class DefaultServerLoopbackAddressesTest {

    private static Set<InetAddress> addresses(Map<String, Object> configuration) {
        try (ApplicationContext ctx = ApplicationContext.run(configuration)) {
            return ctx.getBean(ServerLoopbackAddresses.class).addresses();
        }
    }

    @Test
    void theLoopbackAddressOfTheServer() {
        assertEquals(Set.of(InetAddress.ofLiteral("127.0.0.1")), addresses(Map.of("micronaut.server.host", "127.0.0.1")));
        assertEquals(Set.of(InetAddress.ofLiteral("::1")), addresses(Map.of("micronaut.server.host", "::1")));
    }

    @Test
    void everyAddressOfALoopbackHost() throws UnknownHostException {
        assertEquals(Set.of(InetAddress.getAllByName("localhost")), addresses(Map.of("micronaut.server.host", "localhost")));
    }

    /**
     * Without a host, the server listens on every interface.
     */
    @Test
    void noneWithoutAHost() {
        assertEquals(Set.of(), addresses(Map.of()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.0.0.0", "::", "8.8.8.8", "10.0.0.1", "[::1"})
    void noneForAHostWhichIsNotLoopback(String host) {
        assertEquals(Set.of(), addresses(Map.of("micronaut.server.host", host)));
    }

    @Test
    void readsTheHostOfTheServerConfiguration() {
        HttpServerConfiguration serverConfiguration = new HttpServerConfiguration();
        DefaultServerLoopbackAddresses loopbackAddresses = new DefaultServerLoopbackAddresses(serverConfiguration, new MapPropertyResolver(Map.of()));
        assertEquals(Set.of(), loopbackAddresses.addresses());
        serverConfiguration.setHost("127.0.0.1");
        assertEquals(Set.of(InetAddress.ofLiteral("127.0.0.1")), loopbackAddresses.addresses());
    }

    /**
     * The explicit listeners of the Netty HTTP server take precedence over micronaut.server.host.
     */
    @Test
    void noneWithExplicitListeners() {
        assertEquals(Set.of(), addresses(Map.of(
            "micronaut.server.host", "127.0.0.1",
            "micronaut.server.netty.listeners.public.host", "0.0.0.0",
            "micronaut.server.netty.listeners.public.port", "8080")));
        assertEquals(Set.of(), addresses(Map.of(
            "micronaut.server.host", "127.0.0.1",
            "micronaut.server.netty.listeners.loopback.host", "127.0.0.1")));
    }

    @Test
    void otherNettyPropertiesDoNotPreventTheLoopbackAddress() {
        assertEquals(Set.of(InetAddress.ofLiteral("127.0.0.1")), addresses(Map.of(
            "micronaut.server.host", "127.0.0.1",
            "micronaut.server.netty.max-header-size", "16384")));
    }

    @Test
    void isUsedWithTheHttpServer() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            assertInstanceOf(DefaultServerLoopbackAddresses.class, ctx.getBean(ServerLoopbackAddresses.class));
        }
    }

    @Test
    void allAddressesMustBeLoopback() {
        assertEquals(Set.of(InetAddress.ofLiteral("127.0.0.1")), DefaultServerLoopbackAddresses.loopbackAddresses("127.0.0.1"));
        assertEquals(Set.of(), DefaultServerLoopbackAddresses.loopbackAddresses("8.8.8.8"));
        assertEquals(Set.of(), DefaultServerLoopbackAddresses.loopbackOnly(List.of(InetAddress.ofLiteral("127.0.0.1"), InetAddress.ofLiteral("10.0.0.1"))));
        assertEquals(Set.of(InetAddress.ofLiteral("127.0.0.1"), InetAddress.ofLiteral("::1")),
            DefaultServerLoopbackAddresses.loopbackOnly(List.of(InetAddress.ofLiteral("127.0.0.1"), InetAddress.ofLiteral("::1"))));
    }
}
