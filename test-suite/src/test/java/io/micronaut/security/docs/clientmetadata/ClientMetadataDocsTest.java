package io.micronaut.security.docs.clientmetadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.security.oauth2.client.metadata.ClientMetadata;
import io.micronaut.security.oauth2.client.metadata.ClientMetadataHttpClient;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.oauth2.client.metadata.ReactiveClientMetadataHttpClient;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests of the samples of the Client ID Metadata Documents page of the guide. No request leaves the machine: the replacement
 * answers from memory, and the default client rejects the URLs below before any lookup.
 */
class ClientMetadataDocsTest {

    private static final String CLIENT_ID = "https://client.example.org/client-metadata.json";

    @Test
    void theReplacementIsUsedByBothClients() {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of("spec.name", "ClientMetadataDocsTestReplacement"))) {
            assertInstanceOf(PreRegisteredClientMetadataHttpClient.class, ctx.getBean(ReactiveClientMetadataHttpClient.class));
            ClientMetadata metadata = Mono.from(ctx.getBean(ClientRegistration.class).register(CLIENT_ID)).block();
            assertEquals("Example Client", metadata.clientName());
            assertEquals("Example Client", ctx.getBean(BlockingClientRegistration.class).clientName(CLIENT_ID));

            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Mono.from(ctx.getBean(ClientRegistration.class).register("https://other.example.org/client-metadata.json")).block());
            assertEquals("invalid_client", e.getMessage());
        }
    }

    @Test
    void theDefaultClientRejectsAnInvalidClientIdentifier() {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of("spec.name", "ClientMetadataDocsTest"))) {
            // plain http is rejected before any lookup
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Mono.from(ctx.getBean(ClientRegistration.class).register("http://client.example.org/client-metadata.json")).block());
            assertEquals("invalid_client", e.getMessage());
            InvalidClientMetadataException blocking = assertThrows(InvalidClientMetadataException.class,
                () -> ctx.getBean(ClientMetadataHttpClient.class).clientMetadata("https://client.example.org/"));
            assertEquals(Reason.INVALID_CLIENT_ID_URL, blocking.getReason());
            assertNull(blocking.getStatus());
        }
    }

    @Test
    void transientFailures() {
        // a timeout cannot be told from an address the policy rejects
        assertFalse(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.UNREACHABLE, "message")));
        assertTrue(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.UNEXPECTED_STATUS, "message", null, null, 503)));
        assertTrue(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.UNEXPECTED_STATUS, "message", null, null, 429)));
        assertFalse(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.UNEXPECTED_STATUS, "message", null, null, 404)));
        assertFalse(TransientFailures.isTransient(new InvalidClientMetadataException(Reason.CLIENT_ID_MISMATCH, "message")));
    }

    @Test
    void builder() {
        //tag::builder[]
        ClientMetadata metadata = ClientMetadata.builder()
            .clientId("https://client.example.org/client-metadata.json")
            .clientName("Example Client")
            .redirectUris(List.of("https://client.example.org/callback"))
            .tokenEndpointAuthMethodsSupported(List.of("private_key_jwt"))
            .jwksUri("https://client.example.org/jwks.json")
            .build();
        //end::builder[]
        assertEquals("Example Client", metadata.clientName());
        assertNull(metadata.softwareStatement());
    }
}
