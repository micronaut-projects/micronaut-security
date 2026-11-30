package io.micronaut.security.docs.privatekeyjwt;

import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Property;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ClientAssertionGenerator;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

@Property(name = "spec.name", value = "KmsClientAssertionGeneratorTest")
@MicronautTest(startApplication = false)
class KmsClientAssertionGeneratorTest {

    @Inject
    BeanContext beanContext;

    @Test
    void generatorIsNamedAfterTheClientAndEmitsTheAssertion() {
        ClientAssertionGenerator generator = beanContext.getBean(ClientAssertionGenerator.class, Qualifiers.byName("companyauthserver"));
        assertInstanceOf(KmsClientAssertionGenerator.class, generator);
        String assertion = Mono.from(generator.generateAssertion("XXX", "https://foo.bar")).block();
        assertEquals("signed-by-kms:XXX:https://foo.bar", assertion);
    }
}
