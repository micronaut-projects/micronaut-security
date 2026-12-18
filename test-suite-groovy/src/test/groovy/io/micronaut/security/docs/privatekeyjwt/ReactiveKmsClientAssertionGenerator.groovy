package io.micronaut.security.docs.privatekeyjwt

import io.micronaut.context.annotation.Requires
import io.micronaut.core.async.annotation.SingleResult
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ReactiveClientAssertionGenerator
import jakarta.inject.Named
import jakarta.inject.Singleton
import org.reactivestreams.Publisher
import reactor.core.publisher.Mono

@Requires(property = "spec.name", value = "ReactiveKmsClientAssertionGeneratorTest")
//tag::clazz[]
@Singleton
@Named("companyauthserver")
class ReactiveKmsClientAssertionGenerator implements ReactiveClientAssertionGenerator {

    @Override
    @SingleResult
    Publisher<String> generateAssertion(String clientId, String issuerIdentifier) {
        signWithKms(clientId, issuerIdentifier) // <1>
    }
//end::clazz[]

    private Mono<String> signWithKms(String clientId, String issuerIdentifier) {
        Mono.just("signed-by-kms:${clientId}:${issuerIdentifier}".toString())
    }
//tag::clazz[]
}
//end::clazz[]
