package io.micronaut.security.docs.privatekeyjwt;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ReactiveClientAssertionGenerator;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

@Requires(property = "spec.name", value = "ReactiveKmsClientAssertionGeneratorTest")
//tag::clazz[]
@Singleton
@Named("companyauthserver")
class ReactiveKmsClientAssertionGenerator implements ReactiveClientAssertionGenerator {

    @Override
    @SingleResult
    public Publisher<String> generateAssertion(String clientId, String issuerIdentifier) {
        return signWithKms(clientId, issuerIdentifier); // <1>
    }
//end::clazz[]

    private Mono<String> signWithKms(String clientId, String issuerIdentifier) {
        return Mono.just("signed-by-kms:" + clientId + ":" + issuerIdentifier);
    }
//tag::clazz[]
}
//end::clazz[]
