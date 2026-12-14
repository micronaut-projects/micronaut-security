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
import io.micronaut.core.async.propagation.ReactorPropagation;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.security.annotation.RunAs;
import io.micronaut.security.context.SecurityContextHolder;
import io.micronaut.security.context.ServerRequestContextSecurityContextSupplier;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import org.reactivestreams.Subscriber;
import org.reactivestreams.Subscription;
import reactor.core.CoreSubscriber;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;
import reactor.util.context.Context;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Subscribes to the publishers returned by {@code @RunAs} methods with plain subscribers, from threads with and
 * without a propagated context, to check which authentication each part of the pipeline runs with.
 */
@Property(name = "spec.name", value = "RunAsPublisherScopeTest")
@MicronautTest(startApplication = false)
class RunAsPublisherScopeTest {

    private static final String SPEC_NAME = "RunAsPublisherScopeTest";
    private static final String NONE = "none";
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Inject
    ScopeService scopeService;

    @Inject
    OuterService outerService;

    @BeforeEach
    void noContextIsBound() {
        assertTrue(PropagatedContext.find().isEmpty(), "the test thread must not have a propagated context");
    }

    @Test
    void callerWithoutContextSeesNoAuthenticationDownstream() throws InterruptedException {
        RecordingSubscriber<String> subscriber = new RecordingSubscriber<>(Long.MAX_VALUE);
        scopeService.name().subscribe(subscriber);
        subscriber.await();
        assertEquals(List.of("subscribe:none", "next:system:none", "complete:none"), subscriber.events);

        String downstream = Mono.from(scopeService.name()).map(name -> name + "|" + currentName()).block(TIMEOUT);
        assertEquals("system|none", downstream);
        assertTrue(PropagatedContext.find().isEmpty());
    }

    @Test
    void eachSubscriberSeesTheContextBoundWhereItSubscribed() throws InterruptedException {
        Publisher<String> publisher = scopeService.nameOnAnotherThread();
        RecordingSubscriber<String> alice = new RecordingSubscriber<>(Long.MAX_VALUE);
        RecordingSubscriber<String> bob = new RecordingSubscriber<>(Long.MAX_VALUE);
        as("alice").propagate(() -> publisher.subscribe(alice));
        as("bob").propagate(() -> publisher.subscribe(bob));
        alice.await();
        bob.await();
        assertEquals(List.of("subscribe:alice", "next:system:alice", "complete:alice"), alice.events);
        assertEquals(List.of("subscribe:bob", "next:system:bob", "complete:bob"), bob.events);
    }

    @Test
    void nestedRunAsChainsSeeTheirOwnCaller() {
        String result = as("carol").propagate(() ->
            outerService.chain().map(value -> value + "|" + currentName()).block(TIMEOUT)
        );
        assertEquals("inner|outer|carol", result);
    }

    @Test
    void cancellationInsideTheMethodRunsAsTheRunAsAuthentication() {
        List<String> events = new CopyOnWriteArrayList<>();
        Flux<Long> flux = scopeService.cancellable(events);
        RecordingSubscriber<Long> subscriber = new RecordingSubscriber<>(1);
        as("dave").propagate(() -> flux.subscribe(subscriber));
        subscriber.subscription().cancel();
        assertEquals(List.of("cancel:system", "finally:system"), events);
        assertEquals(List.of("subscribe:dave"), subscriber.events);
    }

    @Test
    void nonReactorSubscriberSeesTheCallerWhileTheMethodSeesTheRunAsReactorContext() throws InterruptedException {
        RecordingSubscriber<String> subscriber = new RecordingSubscriber<>(Long.MAX_VALUE);
        as("erin").propagate(() -> scopeService.contextualName().subscribe(subscriber));
        subscriber.await();
        assertEquals(List.of("subscribe:erin", "next:system:erin", "complete:erin"), subscriber.events);
    }

    @Test
    void requestAndCancelReachTheSourceAsTheRunAsAuthentication() {
        AtomicReference<Subscriber<? super String>> received = new AtomicReference<>();
        List<String> events = new CopyOnWriteArrayList<>();
        RecordingSubscriber<String> subscriber = new RecordingSubscriber<>(0);
        as("frank").propagate(() -> scopeService.fromSource(received::set).subscribe(subscriber));
        Subscriber<? super String> source = received.get();
        assertNotNull(source);
        source.onSubscribe(new RecordingSubscription(events));
        subscriber.subscription().request(2);
        source.onNext("first");
        subscriber.subscription().cancel();
        assertEquals(List.of("request:2:system", "cancel:system"), events);
        assertEquals(List.of("subscribe:frank", "next:first:frank"), subscriber.events);
    }

    @Test
    void signalsAfterCancellationAreDropped() {
        AtomicReference<Subscriber<? super String>> received = new AtomicReference<>();
        RecordingSubscriber<String> subscriber = new RecordingSubscriber<>(0);
        scopeService.fromSource(received::set).subscribe(subscriber);
        Subscriber<? super String> source = received.get();
        source.onSubscribe(new RecordingSubscription(new CopyOnWriteArrayList<>()));
        subscriber.subscription().cancel();
        source.onNext("late");
        source.onError(new IllegalStateException("late"));
        source.onComplete();
        assertEquals(List.of("subscribe:none"), subscriber.events);
    }

    @Test
    void signalsAfterTerminationAreDropped() {
        AtomicReference<Subscriber<? super String>> received = new AtomicReference<>();
        RecordingSubscriber<String> subscriber = new RecordingSubscriber<>(0);
        scopeService.fromSource(received::set).subscribe(subscriber);
        Subscriber<? super String> source = received.get();
        source.onSubscribe(new RecordingSubscription(new CopyOnWriteArrayList<>()));
        source.onError(new IllegalStateException("first"));
        source.onComplete();
        source.onError(new IllegalStateException("second"));
        assertEquals(List.of("subscribe:none", "error:first:none"), subscriber.events);
    }

    @Test
    void secondSubscriptionIsCancelled() {
        AtomicReference<Subscriber<? super String>> received = new AtomicReference<>();
        RecordingSubscriber<String> subscriber = new RecordingSubscriber<>(0);
        scopeService.fromSource(received::set).subscribe(subscriber);
        Subscriber<? super String> source = received.get();
        source.onSubscribe(new RecordingSubscription(new CopyOnWriteArrayList<>()));
        List<String> secondEvents = new CopyOnWriteArrayList<>();
        source.onSubscribe(new RecordingSubscription(secondEvents));
        assertEquals(List.of("cancel:none"), secondEvents);
        assertEquals(List.of("subscribe:none"), subscriber.events);
    }

    @Test
    void exceptionThrownByTheMethodIsSignalledThroughThePublisher() {
        Publisher<String> publisher = scopeService.failing();
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> Mono.from(publisher).block(TIMEOUT));
        assertEquals("expected", e.getMessage());
    }

    @Test
    void callerWithoutContextSeesNoAuthenticationInStageDependents() throws Exception {
        CountDownLatch registered = new CountDownLatch(1);
        CompletableFuture<String> dependent = scopeService.completeOnRunAsThread(registered)
            .thenApply(bodyName -> bodyName + "|" + currentName())
            .toCompletableFuture();
        registered.countDown();
        assertEquals("system|none", dependent.get(10, TimeUnit.SECONDS));
    }

    @Test
    void stageMethodThatThrowsReachesTheCallerAsAFailedStage() {
        String result = as("grace").propagate(() -> scopeService.failingStage()
            .handle((value, throwable) -> unwrap(throwable).getMessage() + "|" + currentName())
            .toCompletableFuture()
            .orTimeout(10, TimeUnit.SECONDS)
            .join());
        assertEquals("expected|grace", result);
    }

    @Test
    void reactorContextFollowsTheDownstreamContext() {
        AtomicReference<Subscriber<? super String>> received = new AtomicReference<>();
        ContextualSubscriber downstream = new ContextualSubscriber();
        scopeService.fromSource(received::set).subscribe(downstream);
        CoreSubscriber<? super String> source = (CoreSubscriber<? super String>) received.get();
        assertFalse(source.currentContext().hasKey("key"));
        assertSame(source.currentContext(), source.currentContext());
        assertTrue(ReactorPropagation.findPropagatedContext(source.currentContext()).isPresent());

        downstream.context = Context.of("key", "value");
        Context context = source.currentContext();
        assertEquals("value", context.get("key"));
        assertEquals("system", ReactorPropagation.findPropagatedContext(context)
            .map(propagatedContext -> propagatedContext.propagate(RunAsPublisherScopeTest::currentName))
            .orElse(NONE));
    }

    @Test
    void signalsAndRequestsMadeWhereTheirContextIsAlreadyBoundAreDelivered() {
        AtomicReference<Subscriber<? super String>> received = new AtomicReference<>();
        AtomicReference<PropagatedContext> runAs = new AtomicReference<>();
        Publisher<String> capturing = subscriber -> {
            runAs.set(PropagatedContext.get());
            received.set(subscriber);
        };
        PropagatedContext henry = as("henry");
        RecordingSubscriber<String> subscriber = new RecordingSubscriber<>(0);
        henry.propagate(() -> scopeService.fromSource(capturing).subscribe(subscriber));
        Subscriber<? super String> source = received.get();
        List<String> events = new CopyOnWriteArrayList<>();
        henry.propagate(() -> {
            source.onSubscribe(new RecordingSubscription(events));
            source.onNext("first");
            source.onComplete();
        });
        runAs.get().propagate(() -> {
            subscriber.subscription().request(1);
            subscriber.subscription().cancel();
        });
        assertEquals(List.of("subscribe:henry", "next:first:henry", "complete:henry"), subscriber.events);
        assertEquals(List.of("request:1:system", "cancel:system"), events);

        RecordingSubscriber<String> failing = new RecordingSubscriber<>(0);
        henry.propagate(() -> scopeService.fromSource(capturing).subscribe(failing));
        Subscriber<? super String> failingSource = received.get();
        henry.propagate(() -> {
            failingSource.onSubscribe(new RecordingSubscription(new CopyOnWriteArrayList<>()));
            failingSource.onError(new IllegalStateException("failed"));
        });
        assertEquals(List.of("subscribe:henry", "error:failed:henry"), failing.events);
    }

    @Test
    void sourceThrowingFromSubscribeLeavesTheCallerContextBound() {
        PropagatedContext ivy = as("ivy");
        String afterThrow = ivy.propagate(() -> {
            Publisher<String> publisher = scopeService.fromSource(subscriber -> {
                throw new IllegalStateException("subscribe failed");
            });
            assertThrows(IllegalStateException.class, () -> publisher.subscribe(new RecordingSubscriber<>(0)));
            assertSame(ivy, PropagatedContext.get());
            return currentName();
        });
        assertEquals("ivy", afterThrow);
        assertTrue(PropagatedContext.find().isEmpty());
    }

    @Test
    void schedulerThreadKeepsNoRunAsContextAfterThePipeline() throws Exception {
        Scheduler scheduler = Schedulers.newSingle("run-as-reused");
        try {
            String result = as("judy").propagate(() -> Mono.from(scopeService.nameOn(scheduler))
                .map(name -> name + "|" + currentName())
                .block(TIMEOUT));
            assertEquals("system|judy", result);
            CompletableFuture<String> afterwards = new CompletableFuture<>();
            scheduler.schedule(() -> afterwards.complete(PropagatedContext.find().isEmpty() ? NONE : currentName()));
            assertEquals(NONE, afterwards.get(10, TimeUnit.SECONDS));
        } finally {
            scheduler.dispose();
        }
    }

    @Test
    void executorThreadKeepsNoRunAsContextAfterTheStageCompletes() throws Exception {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            CountDownLatch registered = new CountDownLatch(1);
            CompletableFuture<String> dependent = as("kate").propagate(() -> scopeService.completeOn(executor, registered)
                .thenApply(name -> name + "|" + currentName())
                .toCompletableFuture());
            registered.countDown();
            String result = dependent.get(10, TimeUnit.SECONDS);
            assertEquals("system|kate", result);
            Future<Boolean> noContext = executor.submit(() -> PropagatedContext.find().isEmpty());
            assertTrue(noContext.get(10, TimeUnit.SECONDS));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void lazyValuesReturnedByTheMethodRunAsWhoeverConsumesThem() {
        String inner = as("lena").propagate(() -> scopeService.innerPublisher()
            .flatMap(publisher -> publisher)
            .block(TIMEOUT));
        assertEquals("lena", inner);
        List<String> streamed = as("lena").propagate(() -> scopeService.stream().toList());
        assertEquals(List.of("lena"), streamed);
    }

    @Test
    void dependentsOfASharedPendingStageRunAsTheCallerThatCalledTheMethod() throws Exception {
        CompletableFuture<String> trigger = new CompletableFuture<>();
        CompletionStage<String> shared = as("mia").propagate(() -> scopeService.relay(trigger));
        CompletableFuture<String> otherCaller = as("noah").propagate(() -> shared
            .thenApply(ignored -> currentName())
            .toCompletableFuture());
        trigger.complete("value");
        assertEquals("mia", otherCaller.get(10, TimeUnit.SECONDS));
    }

    @Test
    void nullArgumentsAreRejected() {
        Publisher<String> publisher = scopeService.fromSource(Mono.just("value"));
        assertThrows(NullPointerException.class, () -> publisher.subscribe(null));

        AtomicReference<Subscriber<? super String>> received = new AtomicReference<>();
        scopeService.fromSource(received::set).subscribe(new RecordingSubscriber<>(0));
        Subscriber<? super String> source = received.get();
        assertThrows(NullPointerException.class, () -> source.onSubscribe(null));
        source.onSubscribe(new RecordingSubscription(new CopyOnWriteArrayList<>()));
        assertThrows(NullPointerException.class, () -> source.onNext(null));
        assertThrows(NullPointerException.class, () -> source.onError(null));
    }

    private static Throwable unwrap(Throwable throwable) {
        return throwable instanceof CompletionException && throwable.getCause() != null ? throwable.getCause() : throwable;
    }

    private static PropagatedContext as(String name) {
        return ServerRequestContextSecurityContextSupplier.withAuthentication(
            Authentication.build(name, List.of("ROLE_USER"))
        );
    }

    private static String currentName() {
        Authentication authentication = SecurityContextHolder.getSecurityContext().getAuthentication();
        return authentication == null ? NONE : authentication.getName();
    }

    private static final class RecordingSubscriber<T> implements Subscriber<T> {
        private final List<String> events = new CopyOnWriteArrayList<>();
        private final CountDownLatch terminated = new CountDownLatch(1);
        private final AtomicReference<Subscription> subscription = new AtomicReference<>();
        private final long initialRequest;

        private RecordingSubscriber(long initialRequest) {
            this.initialRequest = initialRequest;
        }

        @Override
        public void onSubscribe(Subscription s) {
            events.add("subscribe:" + currentName());
            subscription.set(s);
            if (initialRequest > 0) {
                s.request(initialRequest);
            }
        }

        @Override
        public void onNext(T item) {
            events.add("next:" + item + ":" + currentName());
        }

        @Override
        public void onError(Throwable throwable) {
            events.add("error:" + throwable.getMessage() + ":" + currentName());
            terminated.countDown();
        }

        @Override
        public void onComplete() {
            events.add("complete:" + currentName());
            terminated.countDown();
        }

        private Subscription subscription() {
            return subscription.get();
        }

        private void await() throws InterruptedException {
            assertTrue(terminated.await(10, TimeUnit.SECONDS), "the publisher did not terminate");
        }
    }

    private static final class ContextualSubscriber implements CoreSubscriber<String> {
        private volatile Context context = Context.empty();

        @Override
        public Context currentContext() {
            return context;
        }

        @Override
        public void onSubscribe(Subscription s) {
            // the test drives the source directly
        }

        @Override
        public void onNext(String item) {
            // not used
        }

        @Override
        public void onError(Throwable throwable) {
            // not used
        }

        @Override
        public void onComplete() {
            // not used
        }
    }

    private record RecordingSubscription(List<String> events) implements Subscription {
        @Override
        public void request(long n) {
            events.add("request:" + n + ":" + currentName());
        }

        @Override
        public void cancel() {
            events.add("cancel:" + currentName());
        }
    }

    @RunAs(name = "system", roles = "ROLE_HR")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class ScopeService {

        Publisher<String> name() {
            return Mono.fromCallable(RunAsPublisherScopeTest::currentName);
        }

        Publisher<String> nameOnAnotherThread() {
            return Mono.fromCallable(RunAsPublisherScopeTest::currentName).subscribeOn(Schedulers.boundedElastic());
        }

        Publisher<String> contextualName() {
            return Mono.deferContextual(contextView -> Mono.just(
                ReactorPropagation.findPropagatedContext(contextView)
                    .map(propagatedContext -> propagatedContext.propagate(RunAsPublisherScopeTest::currentName))
                    .orElse(NONE)
            ));
        }

        Flux<Long> cancellable(List<String> events) {
            return Flux.<Long>never()
                .doOnCancel(() -> events.add("cancel:" + currentName()))
                .doFinally(signal -> events.add("finally:" + currentName()));
        }

        Publisher<String> fromSource(Publisher<String> source) {
            return source;
        }

        Publisher<String> failing() {
            throw new IllegalStateException("expected");
        }

        CompletionStage<String> completeOnRunAsThread(CountDownLatch callerRegistered) {
            CompletableFuture<String> result = new CompletableFuture<>();
            Thread.startVirtualThread(PropagatedContext.wrapCurrent(() -> {
                try {
                    if (callerRegistered.await(10, TimeUnit.SECONDS)) {
                        result.complete(currentName());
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

        Publisher<String> nameOn(Scheduler scheduler) {
            return Mono.just("value").publishOn(scheduler).map(ignored -> currentName());
        }

        CompletionStage<String> completeOn(ExecutorService executor, CountDownLatch callerRegistered) {
            CompletableFuture<String> result = new CompletableFuture<>();
            Runnable task = () -> {
                try {
                    if (callerRegistered.await(10, TimeUnit.SECONDS)) {
                        result.complete(currentName());
                    } else {
                        result.completeExceptionally(new IllegalStateException("caller did not register"));
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    result.completeExceptionally(e);
                }
            };
            executor.execute(PropagatedContext.wrapCurrent(task));
            return result;
        }

        Mono<Mono<String>> innerPublisher() {
            return Mono.just(Mono.fromCallable(RunAsPublisherScopeTest::currentName));
        }

        Stream<String> stream() {
            return Stream.of("value").map(ignored -> currentName());
        }

        CompletionStage<String> relay(CompletableFuture<String> trigger) {
            return trigger;
        }

        CompletionStage<String> failingStage() {
            throw new IllegalStateException("expected");
        }
    }

    @RunAs(name = "outer", roles = "ROLE_OUTER")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class OuterService {
        private final InnerService innerService;

        OuterService(InnerService innerService) {
            this.innerService = innerService;
        }

        Mono<String> chain() {
            return Mono.from(innerService.name()).map(inner -> inner + "|" + currentName());
        }
    }

    @RunAs(name = "inner", roles = "ROLE_INNER")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class InnerService {
        Publisher<String> name() {
            return Mono.fromCallable(RunAsPublisherScopeTest::currentName);
        }
    }
}
