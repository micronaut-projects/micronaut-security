from typing import Annotated

from jakarta.inject import Inject
from micronaut.context import ApplicationContext
from micronaut.context.annotation import Property
from micronaut.inject.qualifiers import Qualifiers
from micronaut.security.oauth2.endpoint.token.request.clientauth import ReactiveClientAssertionGenerator
from micronaut.test.extensions.junit5.annotation import MicronautTest
from org.junit.jupiter.api import Test
from reactor.core.publisher import Mono

from .ReactiveKmsClientAssertionGenerator import ReactiveKmsClientAssertionGenerator


@Property(name="spec.name", value="ReactiveKmsClientAssertionGeneratorTest")
@MicronautTest(startApplication=False)
class ReactiveKmsClientAssertionGeneratorTest:
    beanContext: Annotated[ApplicationContext, Inject]

    @Test
    def test_generator_is_named_after_the_client_and_emits_the_assertion(self):
        generator = self.beanContext.getBean(ReactiveClientAssertionGenerator, Qualifiers.byName("companyauthserver"))
        assert isinstance(generator, ReactiveKmsClientAssertionGenerator)
        assertion = Mono.from_(generator.generateAssertion("XXX", "https://foo.bar")).block()
        assert assertion == "signed-by-kms:XXX:https://foo.bar"
