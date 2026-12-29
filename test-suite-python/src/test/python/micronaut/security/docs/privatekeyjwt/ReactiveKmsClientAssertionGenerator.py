from jakarta.inject import Named, Singleton
from micronaut.context.annotation import Requires
from micronaut.core.async_.annotation import SingleResult
from micronaut.security.oauth2.endpoint.token.request.clientauth import ReactiveClientAssertionGenerator
from org.reactivestreams import Publisher
from reactor.core.publisher import Mono


@Requires(property="spec.name", value="ReactiveKmsClientAssertionGeneratorTest")
# tag::clazz[]
@Singleton
@Named("companyauthserver")
class ReactiveKmsClientAssertionGenerator(ReactiveClientAssertionGenerator):

    @SingleResult
    def generateAssertion(self, clientId: str, issuerIdentifier: str) -> Publisher[str]:
        return self.sign_with_kms(clientId, issuerIdentifier)  # <1>
# end::clazz[]

    def sign_with_kms(self, clientId: str, issuerIdentifier: str) -> Publisher[str]:
        return Mono.just("signed-by-kms:" + clientId + ":" + issuerIdentifier)
