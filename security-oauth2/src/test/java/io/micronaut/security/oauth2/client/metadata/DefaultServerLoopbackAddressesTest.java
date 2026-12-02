package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.BeanCreatedEvent;
import io.micronaut.context.event.BeanCreatedEventListener;
import io.micronaut.http.server.netty.configuration.NettyHttpServerConfiguration;
import io.micronaut.runtime.server.EmbeddedServer;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The addresses the listeners of the running server are bound to cannot be established, so none is allowed: not for a
 * running server on a loopback host, nor for one whose listener is set in code.
 */
class DefaultServerLoopbackAddressesTest {

    @Test
    void establishesNoAddress() {
        assertEquals(Set.of(), new DefaultServerLoopbackAddresses().addresses());
    }

    @Test
    void establishesNoAddressForARunningServerOnALoopbackHost() {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of("micronaut.server.host", "127.0.0.1"))) {
            assertTrue(server.isRunning());
            ServerLoopbackAddresses addresses = server.getApplicationContext().getBean(ServerLoopbackAddresses.class);
            assertInstanceOf(DefaultServerLoopbackAddresses.class, addresses);
            assertEquals(Set.of(), addresses.addresses());
        }
    }

    /**
     * A listener set in code takes precedence over micronaut.server.host, and creates no property.
     */
    @Test
    void establishesNoAddressForAServerWithAListenerSetInCode() {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of(
            "micronaut.server.host", "127.0.0.1",
            "spec.name", "DefaultServerLoopbackAddressesTest"))) {
            assertTrue(server.isRunning());
            NettyHttpServerConfiguration configuration = server.getApplicationContext().getBean(NettyHttpServerConfiguration.class);
            assertEquals("0.0.0.0", configuration.getListeners().getFirst().getHost());
            assertEquals(Set.of(), server.getApplicationContext().getBean(ServerLoopbackAddresses.class).addresses());
        }
    }

    @Requires(property = "spec.name", value = "DefaultServerLoopbackAddressesTest")
    @Singleton
    static class ListenerInCode implements BeanCreatedEventListener<NettyHttpServerConfiguration> {
        @Override
        public NettyHttpServerConfiguration onCreated(BeanCreatedEvent<NettyHttpServerConfiguration> event) {
            event.getBean().setListeners(List.of(NettyHttpServerConfiguration.NettyListenerConfiguration.createTcp("0.0.0.0", -1, false, null, null)));
            return event.getBean();
        }
    }
}
