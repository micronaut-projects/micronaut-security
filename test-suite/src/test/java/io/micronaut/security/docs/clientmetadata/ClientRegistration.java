package io.micronaut.security.docs.clientmetadata;

import io.micronaut.context.annotation.Requires;
//tag::imports[]
import io.micronaut.security.errors.IssuingAnAccessTokenErrorCode;
import io.micronaut.security.errors.OauthErrorResponseException;
import io.micronaut.security.oauth2.client.metadata.ClientMetadata;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException;
import io.micronaut.security.oauth2.client.metadata.ReactiveClientMetadataHttpClient;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;
//end::imports[]

@Requires(property = "spec.name", pattern = "ClientMetadataDocsTest.*")
//tag::clazz[]
@Singleton
class ClientRegistration {

    private final ReactiveClientMetadataHttpClient clientMetadataHttpClient;

    ClientRegistration(ReactiveClientMetadataHttpClient clientMetadataHttpClient) { // <1>
        this.clientMetadataHttpClient = clientMetadataHttpClient;
    }

    Publisher<ClientMetadata> register(String clientId) {
        return Mono.from(clientMetadataHttpClient.clientMetadata(clientId)) // <2>
            .onErrorMap(InvalidClientMetadataException.class,
                e -> new OauthErrorResponseException(IssuingAnAccessTokenErrorCode.INVALID_CLIENT)); // <3>
    }
}
//end::clazz[]
