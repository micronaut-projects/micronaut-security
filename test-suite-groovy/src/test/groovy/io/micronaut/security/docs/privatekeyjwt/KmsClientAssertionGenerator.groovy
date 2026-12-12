package io.micronaut.security.docs.privatekeyjwt

import io.micronaut.context.annotation.Requires
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ClientAssertionGenerator
import jakarta.inject.Named
import jakarta.inject.Singleton

@Requires(property = "spec.name", value = "KmsClientAssertionGeneratorTest")
//tag::clazz[]
@Singleton
@Named("companyauthserver")
class KmsClientAssertionGenerator implements ClientAssertionGenerator {

    @Override
    String generateAssertion(String clientId, String issuerIdentifier) {
        signWithKms(clientId, issuerIdentifier) // <1>
    }
//end::clazz[]

    private String signWithKms(String clientId, String issuerIdentifier) {
        "signed-by-kms:${clientId}:${issuerIdentifier}".toString()
    }
//tag::clazz[]
}
//end::clazz[]
