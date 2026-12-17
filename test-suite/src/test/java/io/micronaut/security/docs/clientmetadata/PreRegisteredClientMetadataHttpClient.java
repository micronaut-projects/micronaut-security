package io.micronaut.security.docs.clientmetadata;

import io.micronaut.context.annotation.Requires;
//tag::imports[]
import io.micronaut.context.annotation.Replaces;
import io.micronaut.security.oauth2.client.metadata.ClientMetadata;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException;
import io.micronaut.security.oauth2.client.metadata.ReactiveClientMetadataHttpClient;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
//end::imports[]

@Requires(property = "spec.name", value = "ClientMetadataDocsTestReplacement")
//tag::clazz[]
@Singleton
@Replaces(ReactiveClientMetadataHttpClient.class) // <1>
class PreRegisteredClientMetadataHttpClient implements ReactiveClientMetadataHttpClient {

    private static final String CLIENT_ID = "https://client.example.org/client-metadata.json";

    private final Map<String, ClientMetadata> clients = Map.of(CLIENT_ID, ClientMetadata.builder() // <2>
        .clientId(CLIENT_ID)
        .clientName("Example Client")
        .redirectUris(List.of("https://client.example.org/callback"))
        .tokenEndpointAuthMethodsSupported(List.of("none"))
        .build());

    @Override
    public Publisher<ClientMetadata> clientMetadata(String clientId) {
        ClientMetadata metadata = clients.get(clientId);
        return metadata != null
            ? Mono.just(metadata)
            : Mono.error(new InvalidClientMetadataException(InvalidClientMetadataException.Reason.INVALID_CLIENT_ID_URL,
                "The client identifier is not registered")); // <3>
    }
}
//end::clazz[]
