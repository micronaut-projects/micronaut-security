package io.micronaut.security.docs.clientmetadata;

import io.micronaut.context.annotation.Requires;
//tag::imports[]
import io.micronaut.security.oauth2.client.metadata.ClientMetadata;
import io.micronaut.security.oauth2.client.metadata.ClientMetadataHttpClient;
import jakarta.inject.Singleton;
//end::imports[]

@Requires(property = "spec.name", pattern = "ClientMetadataDocsTest.*")
//tag::clazz[]
@Singleton
class BlockingClientRegistration {

    private final ClientMetadataHttpClient clientMetadataHttpClient;

    BlockingClientRegistration(ClientMetadataHttpClient clientMetadataHttpClient) {
        this.clientMetadataHttpClient = clientMetadataHttpClient;
    }

    String clientName(String clientId) { // <1>
        ClientMetadata metadata = clientMetadataHttpClient.clientMetadata(clientId);
        return metadata.clientName() != null ? metadata.clientName() : clientId;
    }
}
//end::clazz[]
