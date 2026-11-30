from typing import Annotated

from jakarta.inject import Named, Singleton
from java.util.concurrent import ExecutorService
from micronaut.context.annotation import Requires
from micronaut.core.async_.annotation import SingleResult
from micronaut.scheduling import TaskExecutors
from micronaut.security.oauth2.endpoint.token.request.clientauth import ClientAssertionGenerator
from org.reactivestreams import Publisher
from reactor.core.publisher import Mono
from reactor.core.scheduler import Schedulers


@Requires(property="spec.name", value="KmsClientAssertionGeneratorTest")
# tag::clazz[]
@Singleton
@Named("companyauthserver")
class KmsClientAssertionGenerator(ClientAssertionGenerator):

    def __init__(self, blockingExecutor: Annotated[ExecutorService, Named(TaskExecutors.BLOCKING)]):
        self.scheduler = Schedulers.fromExecutorService(blockingExecutor)

    @SingleResult
    def generateAssertion(self, clientId: str, issuerIdentifier: str) -> Publisher[str]:
        return Mono.fromCallable(lambda: self.sign_with_kms(clientId, issuerIdentifier)).subscribeOn(self.scheduler)  # <1> <2>
# end::clazz[]

    def sign_with_kms(self, clientId: str, issuerIdentifier: str) -> str:
        return "signed-by-kms:" + clientId + ":" + issuerIdentifier
