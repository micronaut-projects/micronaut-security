package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class DefaultClientMetadataHttpClientTest {

    private static final String CLIENT_ID = "https://example.org/client-metadata";

    @Test
    void returnsTheMetadataOfTheReactiveClient() {
        ClientMetadata metadata = ClientMetadata.builder().clientId(CLIENT_ID).build();
        assertSame(metadata, new DefaultClientMetadataHttpClient(clientId -> Mono.just(metadata)).clientMetadata(CLIENT_ID));
    }

    @Test
    void passesTheClientIdentifier() {
        ClientMetadata metadata = new DefaultClientMetadataHttpClient(clientId -> Mono.just(ClientMetadata.builder().clientId(clientId).build()))
            .clientMetadata(CLIENT_ID);
        assertEquals(CLIENT_ID, metadata.clientId());
    }

    @Test
    void throwsTheErrorOfTheReactiveClient() {
        InvalidClientMetadataException error = new InvalidClientMetadataException(Reason.REDIRECT, "message");
        assertSame(error, assertThrows(InvalidClientMetadataException.class,
            () -> new DefaultClientMetadataHttpClient(clientId -> Mono.error(error)).clientMetadata(CLIENT_ID)));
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
        ClientMetadataHttpClient client = new DefaultClientMetadataHttpClient(clientId -> Mono.empty());
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> client.clientMetadata("https://example.org/client-metadata"));
        assertEquals(Reason.NO_DOCUMENT, e.getReason());
        assertEquals("No client metadata document was returned", e.getMessage());
    }
}
