/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.security.authentication;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.async.propagation.ReactorPropagation;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.security.annotation.RunAs;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.authentication.provider.HttpRequestAuthenticationProvider;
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

import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A user holding only {@code ROLE_EMPLOYEE} calls a bean annotated with {@code @RunAs(roles = "ROLE_HR")}. The code
 * the caller chains after the call must not see {@code ROLE_HR}, while the annotated method's own work must.
 */
@Property(name = "spec.name", value = "RunAsAsyncCallerTest")
@MicronautTest
class RunAsAsyncCallerTest {

    private static final String SPEC_NAME = "RunAsAsyncCallerTest";
    private static final String ROLE_HR = "ROLE_HR";
    private static final String USERNAME = "employee";

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Test
    void monoMappedByTheCallerRunsAsTheCaller() {
        assertCaller(observe("/mono"));
    }

    @Test
    void fluxMappedByTheCallerRunsAsTheCaller() {
        List<Observation> observations = client().retrieve(
            authenticated("/flux"),
            Argument.listOf(Observation.class)
        );
        assertEquals(3, observations.size());
        observations.forEach(RunAsAsyncCallerTest::assertCaller);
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
    void callerErrorHandlingRunsAsTheCaller() {
        assertCaller(observe("/error"));
    }

    @Test
    void dependentOfAPendingCompletionStageRunsAsTheCaller() {
        assertCaller(observe("/pendingStage"));
    }

    @Test
    void dependentOfAFailedCompletionStageRunsAsTheCaller() {
        assertCaller(observe("/failedStage"));
    }

    @Test
    void dependentOfAStageCompletedOnARunAsThreadRunsAsTheCaller() {
        assertCaller(observe("/stageCompletedOnRunAsThread"));
    }

    @Test
    void dependentOfACompletedStageRunsAsTheCaller() {
        assertCaller(observe("/completedStage"));
    }

    @Test
    void codeAfterASynchronousMethodRunsAsTheCaller() {
        assertCaller(observe("/synchronous"));
    }

    @Test
    void bodyOfAReactiveMethodRunsAsTheRunAsAuthentication() {
        assertTrue(hasRole("/body"));
    }

    @Test
    void deferredPublisherRunsAsTheRunAsAuthentication() {
        assertTrue(hasRole("/defer"));
    }

    @Test
    void callablePublisherRunsAsTheRunAsAuthentication() {
        assertTrue(hasRole("/fromCallable"));
    }

    @Test
    void operatorsAfterPublishOnInsideTheMethodRunAsTheRunAsAuthentication() {
        assertTrue(hasRole("/publishOnInside"));
    }

    @Test
    void reactorContextInsideTheMethodCarriesTheRunAsAuthentication() {
        assertTrue(hasRole("/deferContextual"));
    }

    @Test
    void stageCompletedByATaskTheMethodSubmitsRunsAsTheRunAsAuthentication() {
        assertTrue(hasRole("/submittedTask"));
    }

    @Test
    void elementsRequestedOneAtATimeByTheCallerAreProducedAsTheRunAsAuthentication() {
        OneAtATime result = client().retrieve(authenticated("/requestOneAtATime"), OneAtATime.class);
        assertEquals(List.of(true, true, true), result.produced());
        assertEquals(3, result.delivered().size());
        result.delivered().forEach(RunAsAsyncCallerTest::assertCaller);
    }

    @Test
    void dependentOfAStageFailedOnARunAsThreadRunsAsTheCaller() {
        assertCaller(observe("/stageFailedOnRunAsThread"));
    }

    @Test
    void everyDependentOfAStageCompletedOnARunAsThreadRunsAsTheCaller() {
        List<Observation> observations = client().retrieve(
            authenticated("/dependentsOfStageCompletedOnRunAsThread"),
            Argument.listOf(Observation.class)
        );
        assertEquals(2, observations.size());
        observations.forEach(RunAsAsyncCallerTest::assertCaller);
    }

    @Test
    void concurrentCallersEachSeeTheirOwnAuthentication() {
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            assertConcurrentCallers(executor);
        }
    }

    private void assertConcurrentCallers(ExecutorService executor) {
        List<CompletableFuture<Void>> requests = IntStream.range(0, 16)
            .mapToObj(i -> CompletableFuture.runAsync(() -> {
                String username = "user" + i;
                for (String path : List.of("/publishOn", "/stageCompletedOnRunAsThread")) {
                    Observation observation = client().retrieve(
                        HttpRequest.GET("/runAsAsyncCaller" + path).basicAuth(username, "password"),
                        Observation.class
                    );
                    assertEquals(username, observation.name());
                    assertFalse(observation.hr());
                }
            }, executor))
            .toList();
        CompletableFuture.allOf(requests.toArray(CompletableFuture[]::new)).orTimeout(30, TimeUnit.SECONDS).join();
    }

    private static void assertCaller(Observation observation) {
        assertEquals(USERNAME, observation.name());
        assertFalse(observation.hr(), "code chained by the caller must not hold the run-as role");
    }

    private Observation observe(String path) {
        return client().retrieve(authenticated(path), Observation.class);
    }

    private boolean hasRole(String path) {
        return client().retrieve(authenticated(path), Boolean.class);
    }

    private BlockingHttpClient client() {
        return httpClient.toBlocking();
    }

    private static HttpRequest<?> authenticated(String path) {
        return HttpRequest.GET("/runAsAsyncCaller" + path).basicAuth(USERNAME, "password");
    }

    @Serdeable
    record Observation(@Nullable String name, boolean hr) {
    }

    /**
     * @param produced Whether the method's operator held the run-as role, for each element
     * @param delivered What the caller's subscriber saw when each element reached it
     */
    @Serdeable
    record OneAtATime(List<Boolean> produced, List<Observation> delivered) {
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class EmployeeProvider<B> implements HttpRequestAuthenticationProvider<B> {
        @Override
        public @NonNull AuthenticationResponse authenticate(@Nullable HttpRequest<B> requestContext,
                                                            @NonNull AuthenticationRequest<String, String> authRequest) {
            return AuthenticationResponse.success(authRequest.getIdentity(), List.of("ROLE_EMPLOYEE"), Map.of());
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

        Flux<String> flux() {
            return Flux.just("a", "b", "c");
        }

        Publisher<String> publisher() {
            return Mono.just("value");
        }

        Mono<String> error() {
            return Mono.error(new IllegalStateException("expected"));
        }

        CompletionStage<String> pendingStage(CompletableFuture<String> trigger) {
            return trigger;
        }

        CompletionStage<Boolean> completeOnRunAsThread(CountDownLatch callerRegistered) {
            return onRunAsThread(callerRegistered, result -> result.complete(observer.hasRole()));
        }

        CompletionStage<Boolean> failOnRunAsThread(CountDownLatch callerRegistered) {
            return onRunAsThread(callerRegistered, result ->
                result.completeExceptionally(new IllegalStateException("run-as role: " + observer.hasRole())));
        }

        private static CompletionStage<Boolean> onRunAsThread(CountDownLatch callerRegistered,
                                                              Consumer<CompletableFuture<Boolean>> completion) {
            CompletableFuture<Boolean> result = new CompletableFuture<>();
            Thread.startVirtualThread(PropagatedContext.wrapCurrent(() -> {
                try {
                    if (callerRegistered.await(10, TimeUnit.SECONDS)) {
                        completion.accept(result);
                    } else {
                        result.completeExceptionally(new IllegalStateException("caller did not register"));
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    result.completeExceptionally(e);
                }
            }));
            return result;
        }

        CompletionStage<String> completedStage() {
            return CompletableFuture.completedFuture("value");
        }

        String synchronous() {
            return "value";
        }

        Mono<Boolean> body() {
            boolean hasRole = observer.hasRole();
            return Mono.just(hasRole);
        }

        Mono<Boolean> defer() {
            return Mono.defer(() -> Mono.just(observer.hasRole()));
        }

        Mono<Boolean> fromCallable() {
            return Mono.fromCallable(observer::hasRole);
        }

        Mono<Boolean> publishOnInside() {
            return Mono.just("value")
                .publishOn(Schedulers.boundedElastic())
                .map(ignored -> observer.hasRole());
        }

        Mono<Boolean> deferContextual() {
            return Mono.deferContextual(contextView -> Mono.just(
                ReactorPropagation.findPropagatedContext(contextView)
                    .map(propagatedContext -> propagatedContext.propagate(observer::hasRole))
                    .orElse(false)
            ));
        }

        Flux<Boolean> range() {
            return Flux.range(0, 3).map(ignored -> observer.hasRole());
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Secured(SecurityRule.IS_AUTHENTICATED)
    @Controller("/runAsAsyncCaller")
    static class RunAsAsyncCallerController {
        private final HrService hrService;
        private final Observer observer;

        RunAsAsyncCallerController(HrService hrService, Observer observer) {
            this.hrService = hrService;
            this.observer = observer;
        }

        @Get("/mono")
        @SingleResult
        Publisher<Observation> mono() {
            return hrService.mono().map(ignored -> observer.observe());
        }

        @Get("/flux")
        Publisher<List<Observation>> flux() {
            return hrService.flux().map(ignored -> observer.observe()).collectList();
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

        @Get("/error")
        @SingleResult
        Publisher<Observation> error() {
            return hrService.error()
                .map(ignored -> new Observation("unexpected", true))
                .onErrorResume(IllegalStateException.class, e -> Mono.fromCallable(observer::observe));
        }

        @Get("/pendingStage")
        CompletionStage<Observation> pendingStage() {
            CompletableFuture<String> trigger = new CompletableFuture<>();
            CompletionStage<Observation> result = hrService.pendingStage(trigger).thenApply(ignored -> observer.observe());
            trigger.complete("value");
            return result;
        }

        @Get("/failedStage")
        CompletionStage<Observation> failedStage() {
            CompletableFuture<String> trigger = new CompletableFuture<>();
            CompletionStage<Observation> result = hrService.pendingStage(trigger)
                .handle((ignored, throwable) -> observer.observe());
            trigger.completeExceptionally(new IllegalStateException("expected"));
            return result;
        }

        @Get("/stageCompletedOnRunAsThread")
        CompletionStage<Observation> stageCompletedOnRunAsThread() {
            CountDownLatch callerRegistered = new CountDownLatch(1);
            CompletionStage<Observation> result = hrService.completeOnRunAsThread(callerRegistered)
                .thenApply(ignored -> observer.observe());
            callerRegistered.countDown();
            return result;
        }

        @Get("/stageFailedOnRunAsThread")
        CompletionStage<Observation> stageFailedOnRunAsThread() {
            CountDownLatch callerRegistered = new CountDownLatch(1);
            CompletionStage<Observation> result = hrService.failOnRunAsThread(callerRegistered)
                .handle((ignored, throwable) -> throwable != null && throwable.getMessage().endsWith("run-as role: true")
                    ? observer.observe()
                    : new Observation("the body did not fail as the run-as authentication: " + throwable, true));
            callerRegistered.countDown();
            return result;
        }

        @Get("/dependentsOfStageCompletedOnRunAsThread")
        CompletionStage<List<Observation>> dependentsOfStageCompletedOnRunAsThread() {
            CountDownLatch callerRegistered = new CountDownLatch(1);
            CompletionStage<Boolean> stage = hrService.completeOnRunAsThread(callerRegistered);
            AtomicReference<Observation> whenComplete = new AtomicReference<>();
            CompletionStage<Observation> completed = stage.whenComplete((value, throwable) -> whenComplete.set(observer.observe()))
                .thenApply(ignored -> whenComplete.get());
            CompletionStage<Observation> applied = stage.thenApply(ignored -> observer.observe());
            callerRegistered.countDown();
            return completed.thenCombine(applied, List::of);
        }

        @Get("/submittedTask")
        CompletionStage<Boolean> submittedTask() {
            CountDownLatch callerRegistered = new CountDownLatch(1);
            CompletionStage<Boolean> result = hrService.completeOnRunAsThread(callerRegistered);
            callerRegistered.countDown();
            return result;
        }

        @Get("/completedStage")
        CompletionStage<Observation> completedStage() {
            return hrService.completedStage().thenApply(ignored -> observer.observe());
        }

        @Get("/synchronous")
        Observation synchronous() {
            hrService.synchronous();
            return observer.observe();
        }

        @Get("/body")
        @SingleResult
        Publisher<Boolean> body() {
            return hrService.body();
        }

        @Get("/defer")
        @SingleResult
        Publisher<Boolean> defer() {
            return hrService.defer();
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

        @Get("/deferContextual")
        @SingleResult
        Publisher<Boolean> deferContextual() {
            return hrService.deferContextual();
        }

        @Get("/requestOneAtATime")
        OneAtATime requestOneAtATime() {
            List<Boolean> values = new CopyOnWriteArrayList<>();
            List<Observation> delivered = new CopyOnWriteArrayList<>();
            AtomicReference<Subscription> subscription = new AtomicReference<>();
            hrService.range().subscribe(new Subscriber<>() {
                @Override
                public void onSubscribe(Subscription s) {
                    subscription.set(s);
                }

                @Override
                public void onNext(Boolean value) {
                    values.add(value);
                    delivered.add(observer.observe());
                }

                @Override
                public void onError(Throwable t) {
                    // not expected: the test asserts the collected values
                }

                @Override
                public void onComplete() {
                    // the values are returned once requested
                }
            });
            for (int i = 0; i < 3; i++) {
                subscription.get().request(1);
            }
            return new OneAtATime(values, delivered);
        }
    }
}
