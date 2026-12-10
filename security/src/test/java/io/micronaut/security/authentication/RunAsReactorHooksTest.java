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
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Reactor keeps callbacks the caller registers, such as {@code onErrorContinue} or {@code doOnDiscard}, in the
 * Reactor context, and the operators inside a {@code @RunAs} method invoke them. Those callbacks belong to the
 * caller and must run with the caller's authentication.
 */
@Property(name = "spec.name", value = "RunAsReactorHooksTest")
@MicronautTest(startApplication = false)
class RunAsReactorHooksTest {

    private static final String SPEC_NAME = "RunAsReactorHooksTest";
    private static final String NONE = "none";
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Inject
    HooksService service;

    private final List<String> events = new CopyOnWriteArrayList<>();

    @BeforeEach
    void noContextIsBound() {
        assertTrue(PropagatedContext.find().isEmpty(), "the test thread must not have a propagated context");
    }

    @Test
    void onErrorContinueOnAFluxRunsAsTheCaller() {
        List<Integer> values = as("alice").propagate(() -> service.failingOnTwo()
            .onErrorContinue((e, value) -> events.add("continue:" + value + ":" + current()))
            .collectList()
            .block(TIMEOUT));
        assertEquals(List.of(1, 3), values);
        assertEquals(List.of("continue:2:alice:false"), events);
    }

    @Test
    void onErrorContinuePredicateRunsAsTheCallerAndStillDecides() {
        PropagatedContext alice = as("alice");
        List<Integer> values = alice.propagate(() -> service.failingOnTwo()
            .onErrorContinue(e -> events.add("test:" + current()), (e, value) -> events.add("continue:" + current()))
            .collectList()
            .block(TIMEOUT));
        assertEquals(List.of(1, 3), values);
        assertEquals(List.of("test:alice:false", "test:alice:false", "continue:alice:false"), events.subList(0, 3));

        IllegalStateException e = assertThrows(IllegalStateException.class, () -> alice.propagate(() -> service.failingOnTwo()
            .onErrorContinue(IllegalArgumentException.class, (error, value) -> events.add("unexpected"))
            .collectList()
            .block(TIMEOUT)));
        assertEquals("two", e.getMessage());
        assertTrue(events.stream().noneMatch("unexpected"::equals));
    }

    @Test
    void onErrorContinueOnAMonoRunsAsTheCaller() {
        Integer value = as("alice").propagate(() -> service.failingMono()
            .onErrorContinue((e, v) -> events.add("continue:" + v + ":" + current()))
            .block(TIMEOUT));
        assertEquals(null, value);
        assertEquals(List.of("continue:2:alice:false"), events);
    }

    @Test
    void plainErrorFunctionUnderTheStrategyKeyRunsAsTheCaller() {
        BiFunction<Throwable, Object, Throwable> resume = (e, value) -> {
            events.add("resume:" + value + ":" + current());
            return null;
        };
        List<Integer> values = as("alice").propagate(() -> service.failingOnTwo()
            .collectList()
            .contextWrite(Context.of("reactor.onNextError.localStrategy", resume))
            .block(TIMEOUT));
        assertEquals(List.of(1, 3), values);
        assertEquals(List.of("resume:2:alice:false"), events);
    }

    @Test
    void doOnDiscardOnAFluxRunsAsTheCaller() {
        List<Integer> values = as("alice").propagate(() -> service.evens()
            .doOnDiscard(Integer.class, discarded -> events.add("discard:" + discarded + ":" + current()))
            .collectList()
            .block(TIMEOUT));
        assertEquals(List.of(2, 4), values);
        assertEquals(List.of("discard:1:alice:false", "discard:3:alice:false"), events);
    }

    @Test
    void doOnDiscardOnARawPublisherRunsAsTheCaller() {
        List<Integer> values = as("alice").propagate(() -> Flux.from(service.evensPublisher())
            .doOnDiscard(Integer.class, discarded -> events.add("discard:" + discarded + ":" + current()))
            .collectList()
            .block(TIMEOUT));
        assertEquals(List.of(2, 4), values);
        assertEquals(List.of("discard:1:alice:false", "discard:3:alice:false"), events);
    }

    @Test
    void localOperatorErrorHookRunsAsTheCaller() {
        BiFunction<Throwable, Object, Throwable> hook = (e, value) -> {
            events.add("operatorError:" + value + ":" + current());
            return e;
        };
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> as("alice").propagate(() -> service.failingOnTwo()
            .collectList()
            .contextWrite(Context.of("reactor.onOperatorError.local", hook))
            .block(TIMEOUT)));
        assertEquals("two", e.getMessage());
        assertEquals(List.of("operatorError:2:alice:false"), events);
    }

    @Test
    void localRejectedExecutionHookRunsAsTheCaller() {
        Scheduler disposed = Schedulers.newSingle("run-as-disposed");
        disposed.dispose();
        BiFunction<Throwable, Object, Throwable> hook = (e, value) -> {
            events.add("rejected:" + current());
            return e;
        };
        assertThrows(RuntimeException.class, () -> as("alice").propagate(() -> service.onScheduler(disposed)
            .contextWrite(Context.of("reactor.onRejectedExecution.local", hook))
            .block(TIMEOUT)));
        assertTrue(!events.isEmpty() && events.stream().allMatch("rejected:alice:false"::equals), events::toString);
    }

    @Test
    void localDroppedSignalHooksRunAsTheCaller() {
        Consumer<Object> nextDropped = value -> events.add("nextDropped:" + value + ":" + current());
        Consumer<Throwable> errorDropped = error -> events.add("errorDropped:" + error.getMessage() + ":" + current());
        AtomicReference<Subscriber<? super String>> received = new AtomicReference<>();
        HookedSubscriber downstream = new HookedSubscriber(Context.of(
            "reactor.onNextDropped.local", nextDropped,
            "reactor.onErrorDropped.local", errorDropped
        ));
        as("alice").propagate(() -> service.fromSource(received::set).subscribe(downstream));
        Subscriber<? super String> source = received.get();
        source.onSubscribe(new NoopSubscription());
        downstream.subscription.get().cancel();
        source.onNext("late");
        source.onError(new IllegalStateException("late"));
        assertEquals(List.of("nextDropped:late:alice:false", "errorDropped:late:alice:false"), events);
    }

    private static PropagatedContext as(String name) {
        return ServerRequestContextSecurityContextSupplier.withAuthentication(
            Authentication.build(name, List.of("ROLE_USER"))
        );
    }

    private static String current() {
        Authentication authentication = SecurityContextHolder.getSecurityContext().getAuthentication();
        return authentication == null
            ? NONE
            : authentication.getName() + ":" + authentication.getRoles().contains("ROLE_HR");
    }

    private static final class HookedSubscriber implements CoreSubscriber<String> {
        private final Context context;
        private final AtomicReference<Subscription> subscription = new AtomicReference<>();

        private HookedSubscriber(Context context) {
            this.context = context;
        }

        @Override
        public Context currentContext() {
            return context;
        }

        @Override
        public void onSubscribe(Subscription s) {
            subscription.set(s);
        }

        @Override
        public void onNext(String item) {
            // the test only checks dropped signals
        }

        @Override
        public void onError(Throwable throwable) {
            // the test only checks dropped signals
        }

        @Override
        public void onComplete() {
            // the test only checks dropped signals
        }
    }

    private static final class NoopSubscription implements Subscription {
        @Override
        public void request(long n) {
            // the test drives the source directly
        }

        @Override
        public void cancel() {
            // the test drives the source directly
        }
    }

    @RunAs(name = "system", roles = "ROLE_HR")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class HooksService {

        Flux<Integer> failingOnTwo() {
            return Flux.range(1, 3).map(RunAsReactorHooksTest::failOnTwo);
        }

        Mono<Integer> failingMono() {
            return Mono.just(2).map(RunAsReactorHooksTest::failOnTwo);
        }

        Flux<Integer> evens() {
            return Flux.range(1, 4).filter(i -> i % 2 == 0);
        }

        Publisher<Integer> evensPublisher() {
            return Flux.range(1, 4).filter(i -> i % 2 == 0);
        }

        Mono<Integer> onScheduler(Scheduler scheduler) {
            return Mono.just(1).publishOn(scheduler);
        }

        Publisher<String> fromSource(Publisher<String> source) {
            return source;
        }
    }

    private static Integer failOnTwo(Integer value) {
        if (value == 2) {
            throw new IllegalStateException("two");
        }
        return value;
    }
}
