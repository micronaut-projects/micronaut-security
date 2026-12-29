package io.micronaut.security.docs.privatekeyjwt;

import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Property;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ReactiveClientAssertionGenerator;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

@Property(name = "spec.name", value = "ReactiveKmsClientAssertionGeneratorTest")
@MicronautTest(startApplication = false)
class ReactiveKmsClientAssertionGeneratorTest {

    @Inject
    BeanContext beanContext;

    @Test
    void generatorIsNamedAfterTheClientAndEmitsTheAssertion() {
        ReactiveClientAssertionGenerator generator = beanContext.getBean(ReactiveClientAssertionGenerator.class, Qualifiers.byName("companyauthserver"));
        assertInstanceOf(ReactiveKmsClientAssertionGenerator.class, generator);
        assertEquals("signed-by-kms:XXX:https://foo.bar", Mono.from(generator.generateAssertion("XXX", "https://foo.bar")).block());
    }
}
