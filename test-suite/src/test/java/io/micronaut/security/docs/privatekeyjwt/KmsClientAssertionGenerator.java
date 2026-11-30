package io.micronaut.security.docs.privatekeyjwt;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ClientAssertionGenerator;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

import java.util.concurrent.ExecutorService;

@Requires(property = "spec.name", value = "KmsClientAssertionGeneratorTest")
//tag::clazz[]
@Singleton
@Named("companyauthserver")
class KmsClientAssertionGenerator implements ClientAssertionGenerator {
    private final Scheduler scheduler;

    KmsClientAssertionGenerator(@Named(TaskExecutors.BLOCKING) ExecutorService blockingExecutor) {
        this.scheduler = Schedulers.fromExecutorService(blockingExecutor);
    }

    @Override
    @SingleResult
    public Publisher<String> generateAssertion(String clientId, String issuerIdentifier) {
        return Mono.fromCallable(() -> signWithKms(clientId, issuerIdentifier)) // <1>
            .subscribeOn(scheduler); // <2>
    }
//end::clazz[]

    private String signWithKms(String clientId, String issuerIdentifier) {
        return "signed-by-kms:" + clientId + ":" + issuerIdentifier;
    }
//tag::clazz[]
}
//end::clazz[]
