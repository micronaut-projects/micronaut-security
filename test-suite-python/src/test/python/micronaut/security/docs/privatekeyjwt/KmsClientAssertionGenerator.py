from jakarta.inject import Named, Singleton
from micronaut.context.annotation import Requires
from micronaut.security.oauth2.endpoint.token.request.clientauth import ClientAssertionGenerator


@Requires(property="spec.name", value="KmsClientAssertionGeneratorTest")
# tag::clazz[]
@Singleton
@Named("companyauthserver")
class KmsClientAssertionGenerator(ClientAssertionGenerator):

    def generateAssertion(self, clientId: str, issuerIdentifier: str) -> str:
        return self.sign_with_kms(clientId, issuerIdentifier)  # <1>
# end::clazz[]

    def sign_with_kms(self, clientId: str, issuerIdentifier: str) -> str:
        return "signed-by-kms:" + clientId + ":" + issuerIdentifier
