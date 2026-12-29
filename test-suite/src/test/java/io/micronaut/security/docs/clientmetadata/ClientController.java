package io.micronaut.security.docs.clientmetadata;

import io.micronaut.context.annotation.Requires;
//tag::imports[]
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.QueryValue;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.oauth2.client.metadata.ClientMetadata;
import io.micronaut.security.rules.SecurityRule;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;
//end::imports[]

@Requires(property = "spec.name", pattern = "ClientMetadataDocsTest.*")
//tag::clazz[]
@Controller("/clients")
class ClientController {

    private final ClientRegistration clientRegistration;

    ClientController(ClientRegistration clientRegistration) {
        this.clientRegistration = clientRegistration;
    }

    @Secured(SecurityRule.IS_ANONYMOUS)
    @Get
    Publisher<String> clientName(@QueryValue("client_id") String clientId) {
        return Mono.from(clientRegistration.register(clientId)) // <1>
            .map(metadata -> metadata.clientName() != null ? metadata.clientName() : clientId);
    }
}
//end::clazz[]
