package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.netty.channel.DefaultEventLoop;
import io.netty.channel.EventLoop;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultClientMetadataHttpClientTest {

    private static final String CLIENT_ID = "https://example.org/client-metadata";

    @Test
    void returnsTheMetadataOfTheReactiveClient() {
        ClientMetadata metadata = ClientMetadata.builder().clientId(CLIENT_ID).build();
        assertSame(metadata, new DefaultClientMetadataHttpClient(clientId -> Mono.just(metadata), () -> true).clientMetadata(CLIENT_ID));
    }

    @Test
    void implementationsThatOnlyReturnMetadataHaveNoCacheDirectives() {
        ClientMetadata metadata = ClientMetadata.builder().clientId(CLIENT_ID).build();
        ClientMetadataHttpClient blocking = id -> metadata;
        ReactiveClientMetadataHttpClient reactive = id -> Mono.just(metadata);
        ClientMetadataResponse expected = new ClientMetadataResponse(metadata, List.of());
        assertEquals(expected, blocking.clientMetadataResponse(CLIENT_ID));
        assertEquals(expected, Mono.from(reactive.clientMetadataResponse(CLIENT_ID)).block());
        assertEquals(expected, new DefaultClientMetadataHttpClient(reactive, () -> true).clientMetadataResponse(CLIENT_ID));
    }

    @Test
    void cacheControlValuesAreAnImmutableSnapshot() {
        List<String> headers = new ArrayList<>(List.of("no-store"));
        ClientMetadataResponse response = new ClientMetadataResponse(ClientMetadata.builder().clientId(CLIENT_ID).build(), headers);
        headers.clear();
        assertEquals(List.of("no-store"), response.cacheControl());
        assertThrows(UnsupportedOperationException.class, () -> response.cacheControl().clear());
    }

    @Test
    void passesTheClientIdentifier() {
        ClientMetadata metadata = new DefaultClientMetadataHttpClient(clientId -> Mono.just(ClientMetadata.builder().clientId(clientId).build()), () -> true)
            .clientMetadata(CLIENT_ID);
        assertEquals(CLIENT_ID, metadata.clientId());
    }

    @Test
    void throwsTheErrorOfTheReactiveClient() {
        InvalidClientMetadataException error = new InvalidClientMetadataException(Reason.REDIRECT, "message");
        assertSame(error, assertThrows(InvalidClientMetadataException.class,
            () -> new DefaultClientMetadataHttpClient(clientId -> Mono.error(error), () -> true).clientMetadata(CLIENT_ID)));
    }

    @Test
    void blockingClientDelegatesToUserSuppliedReactiveClient() {
        Map<String, Object> config = Map.of("spec.name", "DefaultClientMetadataHttpClientTest");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertInstanceOf(StaticReactiveClientMetadataHttpClient.class, ctx.getBean(ReactiveClientMetadataHttpClient.class));
            assertSame(StaticReactiveClientMetadataHttpClient.METADATA,
                ctx.getBean(ClientMetadataHttpClient.class).clientMetadata("https://example.org/client-metadata"));
        }
    }

    @Requires(property = "spec.name", value = "DefaultClientMetadataHttpClientTest")
    @Replaces(DefaultReactiveClientMetadataHttpClient.class)
    @Singleton
    static class StaticReactiveClientMetadataHttpClient implements ReactiveClientMetadataHttpClient {
        static final ClientMetadata METADATA = ClientMetadata.builder().clientId("https://example.org/client-metadata").build();

        @Override
        public Publisher<ClientMetadata> clientMetadata(String clientId) {
            return Mono.just(METADATA);
        }
    }

    @Test
    void blockingClientRejectsEmptyPublisher() {
        ClientMetadataHttpClient client = new DefaultClientMetadataHttpClient(clientId -> Mono.empty(), () -> true);
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> client.clientMetadata("https://example.org/client-metadata"));
        assertEquals(Reason.NO_DOCUMENT, e.getReason());
        assertEquals("No client metadata document was returned", e.getMessage());
    }

    /**
     * Neither the reactive client is called nor its publisher subscribed to.
     */
    @Test
    void doesNotFetchOnAThreadWhichMayNotBlock() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        AtomicInteger subscriptions = new AtomicInteger();
        ClientMetadataHttpClient client = new DefaultClientMetadataHttpClient(clientId -> {
            calls.incrementAndGet();
            return Mono.<ClientMetadata>never().doOnSubscribe(_ -> subscriptions.incrementAndGet());
        }, new NettyBlockingCalls());
        Callable<String> call = () -> {
            assertThrows(IllegalStateException.class, () -> client.clientMetadataResponse(CLIENT_ID));
            return assertThrows(IllegalStateException.class, () -> client.clientMetadata(CLIENT_ID)).getMessage();
        };

        // a thread of Reactor, which is not one of Netty
        String message = Mono.fromCallable(call).subscribeOn(Schedulers.parallel()).toFuture().get(10, TimeUnit.SECONDS);
        assertTrue(message.startsWith("The blocking client metadata client was called on the thread parallel-"), message);

        // an event loop of Netty, whose thread Reactor does not know
        EventLoop eventLoop = new DefaultEventLoop();
        try {
            assertFalse(eventLoop.submit(Schedulers::isInNonBlockingThread).get(10, TimeUnit.SECONDS));
            eventLoop.submit(call).get(10, TimeUnit.SECONDS);
        } finally {
            eventLoop.shutdownGracefully(0, 0, TimeUnit.SECONDS);
        }
        assertEquals(0, calls.get());
        assertEquals(0, subscriptions.get());
    }
}
