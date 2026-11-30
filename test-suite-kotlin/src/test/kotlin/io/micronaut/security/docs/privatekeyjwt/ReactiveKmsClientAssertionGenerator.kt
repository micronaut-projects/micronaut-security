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
class ReactiveKmsClientAssertionGenerator : ReactiveClientAssertionGenerator {

    @SingleResult
    override fun generateAssertion(clientId: String, issuerIdentifier: String): Publisher<String> {
        return signWithKms(clientId, issuerIdentifier) // <1>
    }
//end::clazz[]

    private fun signWithKms(clientId: String, issuerIdentifier: String): Mono<String> =
        Mono.just("signed-by-kms:$clientId:$issuerIdentifier")
//tag::clazz[]
}
//end::clazz[]
