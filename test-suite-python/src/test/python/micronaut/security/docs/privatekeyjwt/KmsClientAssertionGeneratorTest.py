from typing import Annotated

from jakarta.inject import Inject
from micronaut.context import ApplicationContext
from micronaut.context.annotation import Property
from micronaut.inject.qualifiers import Qualifiers
from micronaut.security.oauth2.endpoint.token.request.clientauth import ClientAssertionGenerator
from micronaut.test.extensions.junit5.annotation import MicronautTest
from org.junit.jupiter.api import Test

from .KmsClientAssertionGenerator import KmsClientAssertionGenerator


@Property(name="spec.name", value="KmsClientAssertionGeneratorTest")
@MicronautTest(startApplication=False)
class KmsClientAssertionGeneratorTest:
    beanContext: Annotated[ApplicationContext, Inject]

    @Test
    def test_generator_is_named_after_the_client_and_returns_the_assertion(self):
        generator = self.beanContext.getBean(ClientAssertionGenerator, Qualifiers.byName("companyauthserver"))
        assert isinstance(generator, KmsClientAssertionGenerator)
        assert generator.generateAssertion("XXX", "https://foo.bar") == "signed-by-kms:XXX:https://foo.bar"
