package io.micronaut.security.docs.privatekeyjwt

import io.micronaut.context.BeanContext
import io.micronaut.context.annotation.Property
import io.micronaut.inject.qualifiers.Qualifiers
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ReactiveClientAssertionGenerator
import io.micronaut.test.extensions.spock.annotation.MicronautTest
import jakarta.inject.Inject
import reactor.core.publisher.Mono
import spock.lang.Specification

@Property(name = "spec.name", value = "ReactiveKmsClientAssertionGeneratorTest")
@MicronautTest(startApplication = false)
class ReactiveKmsClientAssertionGeneratorTest extends Specification {

    @Inject
    BeanContext beanContext

    void "generator is named after the client and emits the assertion"() {
        when:
        ReactiveClientAssertionGenerator generator = beanContext.getBean(ReactiveClientAssertionGenerator, Qualifiers.byName("companyauthserver"))

        then:
        generator instanceof ReactiveKmsClientAssertionGenerator
        Mono.from(generator.generateAssertion("XXX", "https://foo.bar")).block() == "signed-by-kms:XXX:https://foo.bar"
    }
}
