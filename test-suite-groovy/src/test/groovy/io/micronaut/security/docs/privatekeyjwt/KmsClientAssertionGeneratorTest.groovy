package io.micronaut.security.docs.privatekeyjwt

import io.micronaut.context.BeanContext
import io.micronaut.context.annotation.Property
import io.micronaut.inject.qualifiers.Qualifiers
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ClientAssertionGenerator
import io.micronaut.test.extensions.spock.annotation.MicronautTest
import jakarta.inject.Inject
import spock.lang.Specification

@Property(name = "spec.name", value = "KmsClientAssertionGeneratorTest")
@MicronautTest(startApplication = false)
class KmsClientAssertionGeneratorTest extends Specification {

    @Inject
    BeanContext beanContext

    void "generator is named after the client and returns the assertion"() {
        when:
        ClientAssertionGenerator generator = beanContext.getBean(ClientAssertionGenerator, Qualifiers.byName("companyauthserver"))

        then:
        generator instanceof KmsClientAssertionGenerator
        generator.generateAssertion("XXX", "https://foo.bar") == "signed-by-kms:XXX:https://foo.bar"
    }
}
