package io.micronaut.security.docs.privatekeyjwt

import io.micronaut.context.BeanContext
import io.micronaut.context.annotation.Property
import io.micronaut.inject.qualifiers.Qualifiers
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ClientAssertionGenerator
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Inject
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Test
import reactor.core.publisher.Mono

@Property(name = "spec.name", value = "KmsClientAssertionGeneratorTest")
@MicronautTest(startApplication = false)
internal class KmsClientAssertionGeneratorTest {

    @Inject
    lateinit var beanContext: BeanContext

    @Test
    fun generatorIsNamedAfterTheClientAndEmitsTheAssertion() {
        val generator = beanContext.getBean(ClientAssertionGenerator::class.java, Qualifiers.byName("companyauthserver"))
        assertInstanceOf(KmsClientAssertionGenerator::class.java, generator)
        val assertion = Mono.from(generator.generateAssertion("XXX", "https://foo.bar")).block()
        assertEquals("signed-by-kms:XXX:https://foo.bar", assertion)
    }
}
