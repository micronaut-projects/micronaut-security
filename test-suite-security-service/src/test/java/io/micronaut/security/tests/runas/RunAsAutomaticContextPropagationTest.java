package io.micronaut.security.tests.runas;

import io.micrometer.context.ContextRegistry;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.async.propagation.ReactorPropagation;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.security.annotation.RunAs;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.authentication.AuthenticationRequest;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.authentication.provider.HttpRequestAuthenticationProvider;
import io.micronaut.security.context.SecurityContextHolder;
import io.micronaut.security.context.ServerRequestContextSecurityContextSupplier;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.security.utils.SecurityService;
import io.micronaut.serde.annotation.Serdeable;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import org.reactivestreams.Subscriber;
import org.reactivestreams.Subscription;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the {@code @RunAs} caller checks with {@code io.micrometer:context-propagation} on the classpath, where
 * Micronaut Reactor enables Reactor's automatic context propagation and restores the propagated context from the
 * Reactor context.
 */
@Property(name = "spec.name", value = "RunAsAutomaticContextPropagationTest")
@MicronautTest
class RunAsAutomaticContextPropagationTest {

    private static final String SPEC_NAME = "RunAsAutomaticContextPropagationTest";
    private static final String ROLE_HR = "ROLE_HR";
    private static final String USERNAME = "employee";

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Inject
    HrService hrService;

    @Test
    void fluxMappedByTheCallerRunsAsTheCaller() {
        List<Observation> observations = httpClient.toBlocking().retrieve(
            authenticated("/flux"),
            Argument.listOf(Observation.class)
        );
        assertEquals(3, observations.size());
        observations.forEach(RunAsAutomaticContextPropagationTest::assertCaller);
    }

    @Test
    void callerCallbacksInTheReactorContextRunAsTheCaller() {
        for (String path : List.of("/onErrorContinueFlux", "/onErrorContinueMono", "/doOnDiscardPublisher")) {
            List<Observation> observations = httpClient.toBlocking().retrieve(
                authenticated(path),
                Argument.listOf(Observation.class)
            );
            assertFalse(observations.isEmpty(), path);
            observations.forEach(RunAsAutomaticContextPropagationTest::assertCaller);
        }
    }

    @Test
    void monoSubscriberIdentityComesFromTheReactorContext() throws Exception {
        Mono<String> mono = as("alice").propagate(() -> hrService.currentOnAnotherThread());
        RecordingSubscriber plain = new RecordingSubscriber();
        as("bob").propagate(() -> mono.subscribe(plain));
        plain.subscription.get().request(1);
        assertTrue(plain.received.await(10, TimeUnit.SECONDS));
        assertEquals("next:alice:true:none", plain.events.get(0));

        String blocked = as("bob").propagate(() -> mono.map(body -> body + "|" + current()).block(Duration.ofSeconds(10)));
        assertEquals("alice:true|bob:false", blocked);
    }

    @Test
    void callerErrorHandlingRunsAsTheCaller() {
        assertCaller(observe("/error"));
    }

    @Test
    void dependentOfAStageCompletedOnARunAsThreadRunsAsTheCaller() {
        assertCaller(observe("/stageCompletedOnRunAsThread"));
    }

    @Test
    void eachPlainSubscriberSeesItsOwnContextWhileRequestAndCancelRunAsTheRunAsAuthentication() throws Exception {
        PropagatedContext alice = as("alice");
        PropagatedContext bob = as("bob");
        List<String> sourceEvents = new CopyOnWriteArrayList<>();
        Publisher<String> publisher = alice.propagate(() -> hrService.observedOnAnotherThread(sourceEvents));
        RecordingSubscriber alices = new RecordingSubscriber();
        RecordingSubscriber bobs = new RecordingSubscriber();
        alice.propagate(() -> publisher.subscribe(alices));
        bob.propagate(() -> publisher.subscribe(bobs));
        alices.subscription.get().request(1);
        bobs.subscription.get().request(1);
        assertTrue(alices.received.await(10, TimeUnit.SECONDS));
        assertTrue(bobs.received.await(10, TimeUnit.SECONDS));
        alices.subscription.get().cancel();
        bobs.subscription.get().cancel();
        assertEquals(List.of("next:alice:true:alice:false"), alices.events);
        assertEquals(List.of("next:alice:true:bob:false"), bobs.events);
        assertEquals(List.of("cancel:alice:true", "cancel:alice:true"), sourceEvents);
    }

    @Test
    void automaticContextPropagationIsEnabled() {
        assertTrue(ContextRegistry.getInstance().getThreadLocalAccessors().stream()
            .anyMatch(accessor -> ReactorPropagation.PROPAGATED_CONTEXT_REACTOR_CONTEXT_VIEW_KEY.equals(accessor.key())));
    }

    @Test
    void monoMappedByTheCallerRunsAsTheCaller() {
        assertCaller(observe("/mono"));
    }

    @Test
    void rawPublisherMappedByTheCallerRunsAsTheCaller() {
        assertCaller(observe("/publisher"));
    }

    @Test
    void callerOperatorsAfterPublishOnRunAsTheCaller() {
        assertCaller(observe("/publishOn"));
    }

    @Test
    void callablePublisherRunsAsTheRunAsAuthentication() {
        assertTrue(httpClient.toBlocking().retrieve(authenticated("/fromCallable"), Boolean.class));
    }

    @Test
    void operatorsAfterPublishOnInsideTheMethodRunAsTheRunAsAuthentication() {
        assertTrue(httpClient.toBlocking().retrieve(authenticated("/publishOnInside"), Boolean.class));
    }

    private static PropagatedContext as(String name) {
        return ServerRequestContextSecurityContextSupplier.withAuthentication(
            Authentication.build(name, List.of("ROLE_EMPLOYEE"))
        );
    }

    private static String current() {
        Authentication authentication = SecurityContextHolder.getSecurityContext().getAuthentication();
        return authentication == null
            ? "none"
            : authentication.getName() + ":" + authentication.getRoles().contains(ROLE_HR);
    }

    private static final class RecordingSubscriber implements Subscriber<String> {
        private final List<String> events = new CopyOnWriteArrayList<>();
        private final AtomicReference<Subscription> subscription = new AtomicReference<>();
        private final CountDownLatch received = new CountDownLatch(1);

        @Override
        public void onSubscribe(Subscription s) {
            subscription.set(s);
        }

        @Override
        public void onNext(String item) {
            events.add("next:" + item + ":" + current());
            received.countDown();
        }

        @Override
        public void onError(Throwable throwable) {
            events.add("error:" + throwable.getMessage());
        }

        @Override
        public void onComplete() {
            events.add("complete");
        }
    }

    private static void assertCaller(Observation observation) {
        assertEquals(USERNAME, observation.name());
        assertFalse(observation.hr(), "code chained by the caller must not hold the run-as role");
    }

    private Observation observe(String path) {
        return httpClient.toBlocking().retrieve(authenticated(path), Observation.class);
    }

    private static HttpRequest<?> authenticated(String path) {
        return HttpRequest.GET("/runAsAutomatic" + path).basicAuth(USERNAME, "password");
    }

    @Serdeable
    record Observation(@Nullable String name, boolean hr) {
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class EmployeeProvider<B> implements HttpRequestAuthenticationProvider<B> {
        @Override
        public @NonNull AuthenticationResponse authenticate(@Nullable HttpRequest<B> requestContext,
                                                            @NonNull AuthenticationRequest<String, String> authRequest) {
            return AuthenticationResponse.success(USERNAME, List.of("ROLE_EMPLOYEE"), Map.of());
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class Observer {
        private final SecurityService securityService;

        Observer(SecurityService securityService) {
            this.securityService = securityService;
        }

        Observation observe() {
            return new Observation(securityService.username().orElse(null), securityService.hasRole(ROLE_HR));
        }

        boolean hasRole() {
            return securityService.hasRole(ROLE_HR);
        }
    }

    @RunAs(roles = ROLE_HR)
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class HrService {
        private final Observer observer;

        HrService(Observer observer) {
            this.observer = observer;
        }

        Mono<String> mono() {
            return Mono.just("value");
        }

        Publisher<String> publisher() {
            return Mono.just("value");
        }

        Flux<String> flux() {
            return Flux.just("a", "b", "c");
        }

        Mono<String> error() {
            return Mono.error(new IllegalStateException("expected"));
        }

        CompletionStage<Boolean> completeOnRunAsThread(CountDownLatch callerRegistered) {
            CompletableFuture<Boolean> result = new CompletableFuture<>();
            Runnable task = () -> {
                try {
                    if (callerRegistered.await(10, TimeUnit.SECONDS)) {
                        result.complete(observer.hasRole());
                    } else {
                        result.completeExceptionally(new IllegalStateException("caller did not register"));
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    result.completeExceptionally(e);
                }
            };
            Thread.startVirtualThread(PropagatedContext.wrapCurrent(task));
            return result;
        }

        Publisher<String> observedOnAnotherThread(List<String> sourceEvents) {
            return Flux.<String>create(sink -> sink.onRequest(n -> sink.next(current())))
                .doOnCancel(() -> sourceEvents.add("cancel:" + current()))
                .subscribeOn(Schedulers.boundedElastic());
        }

        Mono<String> currentOnAnotherThread() {
            return Mono.fromCallable(RunAsAutomaticContextPropagationTest::current)
                .subscribeOn(Schedulers.boundedElastic());
        }

        Flux<Integer> failingOnTwo() {
            return Flux.range(1, 3).map(HrService::failOnTwo);
        }

        Mono<Integer> failingMono() {
            return Mono.just(2).map(HrService::failOnTwo);
        }

        Publisher<Integer> evens() {
            return Flux.range(1, 4).filter(i -> i % 2 == 0);
        }

        private static Integer failOnTwo(Integer value) {
            if (value == 2) {
                throw new IllegalStateException("two");
            }
            return value;
        }

        Mono<Boolean> fromCallable() {
            return Mono.fromCallable(observer::hasRole);
        }

        Mono<Boolean> publishOnInside() {
            return Mono.just("value")
                .publishOn(Schedulers.boundedElastic())
                .map(ignored -> observer.hasRole());
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Secured(SecurityRule.IS_AUTHENTICATED)
    @Controller("/runAsAutomatic")
    static class RunAsAutomaticController {
        private final HrService hrService;
        private final Observer observer;

        RunAsAutomaticController(HrService hrService, Observer observer) {
            this.hrService = hrService;
            this.observer = observer;
        }

        @Get("/mono")
        @SingleResult
        Publisher<Observation> mono() {
            return hrService.mono().map(ignored -> observer.observe());
        }

        @Get("/publisher")
        @SingleResult
        Publisher<Observation> publisher() {
            return Mono.from(hrService.publisher()).map(ignored -> observer.observe());
        }

        @Get("/publishOn")
        @SingleResult
        Publisher<Observation> publishOn() {
            return hrService.mono()
                .publishOn(Schedulers.boundedElastic())
                .map(ignored -> observer.observe());
        }

        @Get("/flux")
        Publisher<List<Observation>> flux() {
            return hrService.flux().map(ignored -> observer.observe()).collectList();
        }

        @Get("/onErrorContinueFlux")
        Mono<List<Observation>> onErrorContinueFlux() {
            List<Observation> observations = new CopyOnWriteArrayList<>();
            return hrService.failingOnTwo()
                .onErrorContinue((e, value) -> observations.add(observer.observe()))
                .then(Mono.fromCallable(() -> observations));
        }

        @Get("/onErrorContinueMono")
        Mono<List<Observation>> onErrorContinueMono() {
            List<Observation> observations = new CopyOnWriteArrayList<>();
            return hrService.failingMono()
                .onErrorContinue((e, value) -> observations.add(observer.observe()))
                .then(Mono.fromCallable(() -> observations));
        }

        @Get("/doOnDiscardPublisher")
        Mono<List<Observation>> doOnDiscardPublisher() {
            List<Observation> observations = new CopyOnWriteArrayList<>();
            return Flux.from(hrService.evens())
                .doOnDiscard(Integer.class, discarded -> observations.add(observer.observe()))
                .then(Mono.fromCallable(() -> observations));
        }

        @Get("/error")
        @SingleResult
        Publisher<Observation> error() {
            return hrService.error()
                .map(ignored -> new Observation("unexpected", true))
                .onErrorResume(IllegalStateException.class, e -> Mono.fromCallable(observer::observe));
        }

        @Get("/stageCompletedOnRunAsThread")
        CompletionStage<Observation> stageCompletedOnRunAsThread() {
            CountDownLatch callerRegistered = new CountDownLatch(1);
            CompletionStage<Observation> result = hrService.completeOnRunAsThread(callerRegistered)
                .thenApply(ignored -> observer.observe());
            callerRegistered.countDown();
            return result;
        }

        @Get("/fromCallable")
        @SingleResult
        Publisher<Boolean> fromCallable() {
            return hrService.fromCallable();
        }

        @Get("/publishOnInside")
        @SingleResult
        Publisher<Boolean> publishOnInside() {
            return hrService.publishOnInside();
        }
    }
}
