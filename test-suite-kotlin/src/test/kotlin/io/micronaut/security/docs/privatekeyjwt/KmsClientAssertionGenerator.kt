package io.micronaut.security.docs.privatekeyjwt

import io.micronaut.context.annotation.Requires
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ClientAssertionGenerator
import jakarta.inject.Named
import jakarta.inject.Singleton

@Requires(property = "spec.name", value = "KmsClientAssertionGeneratorTest")
//tag::clazz[]
@Singleton
@Named("companyauthserver")
class KmsClientAssertionGenerator : ClientAssertionGenerator {

    override fun generateAssertion(clientId: String, issuerIdentifier: String): String {
        return signWithKms(clientId, issuerIdentifier) // <1>
    }
//end::clazz[]

    private fun signWithKms(clientId: String, issuerIdentifier: String): String =
        "signed-by-kms:$clientId:$issuerIdentifier"
//tag::clazz[]
}
//end::clazz[]
