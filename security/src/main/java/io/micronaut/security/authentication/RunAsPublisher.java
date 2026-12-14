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

import io.micronaut.core.annotation.Internal;
import io.micronaut.core.async.propagation.ReactorPropagation;
import io.micronaut.core.propagation.PropagatedContext;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import org.reactivestreams.Subscriber;
import org.reactivestreams.Subscription;
import reactor.core.CoreSubscriber;
import reactor.core.publisher.Operators;
import reactor.util.context.Context;

import java.util.List;
import java.util.Objects;
import java.util.function.BiFunction;
import java.util.function.BiPredicate;
import java.util.function.Consumer;

/**
 * Scopes a run-as context to the publisher returned by a {@link io.micronaut.security.annotation.RunAs} method.
 * <p>
 * Subscribing, requesting and cancelling run with the run-as context bound, so the work the method's publisher
 * does in response runs as the run-as authentication, and the Reactor context seen by the method's operators
 * carries the run-as context. Every signal delivered to the subscriber runs with the context that was bound on
 * the thread that subscribed, or with no context when none was bound, so code chained after the method runs as
 * the caller. Callbacks the caller registers in the Reactor context, such as {@code doOnDiscard} or
 * {@code onErrorContinue}, are invoked by the method's operators; they also run with the caller's context.
 *
 * @param <T> The element type
 * @since 5.6.0
 */
@Internal
final class RunAsPublisher<T> implements Publisher<T> {

    /**
     * Reactor context keys holding a {@link Consumer} the caller registered, for example with
     * {@code doOnDiscard}. Reactor declares them as package-private constants in {@code reactor.core.publisher.Hooks}.
     */
    static final List<String> CALLER_CONSUMER_HOOK_KEYS = List.of(
        "reactor.onDiscard.local",
        "reactor.onNextDropped.local",
        "reactor.onErrorDropped.local"
    );

    /**
     * Reactor context keys holding a {@link BiFunction} the caller registered, for example the error strategy of
     * {@code onErrorContinue}. Reactor declares them as package-private constants in
     * {@code reactor.core.publisher.Hooks} and {@code reactor.core.publisher.OnNextFailureStrategy}.
     */
    static final List<String> CALLER_FUNCTION_HOOK_KEYS = List.of(
        "reactor.onNextError.localStrategy",
        "reactor.onOperatorError.local",
        "reactor.onRejectedExecution.local"
    );

    private final Publisher<T> source;
    private final PropagatedContext runAsContext;

    /**
     * @param source The publisher returned by the intercepted method
     * @param runAsContext The propagated context carrying the run-as authentication
     */
    RunAsPublisher(Publisher<T> source, PropagatedContext runAsContext) {
        this.source = source;
        this.runAsContext = runAsContext;
    }

    @Override
    public void subscribe(Subscriber<? super T> subscriber) {
        Objects.requireNonNull(subscriber, "subscriber");
        RunAsSubscriber<T> runAsSubscriber = new RunAsSubscriber<>(subscriber, PropagatedContext.getOrEmpty(), runAsContext);
        runAsContext.propagate(() -> source.subscribe(runAsSubscriber));
    }

    /**
     * Delivers the source's signals with the caller context bound and forwards requests and cancellation with
     * the run-as context bound. Each call is made directly when the current thread already holds the required
     * context: the caller's context instance, or no context at all for a caller without one. Signals emitted inside
     * {@link #request(long)} arrive with the run-as context bound, so in the common flow each of them switches to the
     * caller's context.
     *
     * @param <T> The element type
     */
    private static final class RunAsSubscriber<T> implements CoreSubscriber<T>, Subscription {

        private final Subscriber<? super T> actual;
        private final PropagatedContext callerContext;
        private final boolean callerHasNoContext;
        private final PropagatedContext runAsContext;
        /**
         * The downstream Reactor context with the run-as context added. It is rebuilt when the downstream context
         * changes, for example when a subscriber returns an empty context until its own downstream is attached.
         */
        private @Nullable AugmentedContext augmentedContext;
        /**
         * Not volatile: it is written in {@link #onSubscribe(Subscription)} before this subscription is handed to the
         * subscriber, so {@link #request(long)} and {@link #cancel()} only run after the subscriber received it, and
         * a subscriber calling them from another thread must have published it there safely. The signals that read it
         * are serial with a happens-before relationship between them (Reactive Streams rule 1.3).
         */
        private @Nullable Subscription upstream;
        private volatile boolean done;

        RunAsSubscriber(Subscriber<? super T> actual, PropagatedContext callerContext, PropagatedContext runAsContext) {
            this.actual = actual;
            this.callerContext = callerContext;
            this.callerHasNoContext = callerContext.isEmpty();
            this.runAsContext = runAsContext;
        }

        /**
         * @return Whether the current thread already holds the caller's context. For a caller without a context this
         * is the case when no non-empty context is bound: in thread-local mode an empty context is never bound, and in
         * scoped-value mode a bound empty context is treated the same as none.
         */
        private boolean inCallerContext() {
            return callerHasNoContext ? !PropagatedContext.exists() : callerContext.isBound();
        }

        @Override
        public Context currentContext() {
            Context downstreamContext = actual instanceof CoreSubscriber<? super T> coreSubscriber
                ? coreSubscriber.currentContext()
                : Context.empty();
            AugmentedContext augmented = augmentedContext;
            if (augmented == null || augmented.downstream() != downstreamContext) {
                augmented = new AugmentedContext(downstreamContext, upstreamContext(downstreamContext));
                augmentedContext = augmented;
            }
            return augmented.context();
        }

        /**
         * The Reactor context offered to the method's operators: the downstream context with the run-as context,
         * and with the caller's callbacks wrapped so that they run with the caller's context.
         *
         * @param downstreamContext The downstream Reactor context
         * @return The Reactor context for the method's operators
         */
        @SuppressWarnings("unchecked")
        private Context upstreamContext(Context downstreamContext) {
            Context context = ReactorPropagation.addPropagatedContext(downstreamContext, runAsContext);
            for (String key : CALLER_CONSUMER_HOOK_KEYS) {
                Object hook = context.getOrDefault(key, null);
                if (hook instanceof Consumer<?> consumer) {
                    context = context.put(key, new CallerConsumer((Consumer<Object>) consumer));
                }
            }
            for (String key : CALLER_FUNCTION_HOOK_KEYS) {
                Object hook = context.getOrDefault(key, null);
                if (hook instanceof BiFunction<?, ?, ?> function) {
                    context = context.put(key, new CallerFunction((BiFunction<Throwable, Object, Throwable>) function));
                }
            }
            return context;
        }

        @Override
        public void onSubscribe(Subscription subscription) {
            Objects.requireNonNull(subscription, "subscription");
            if (upstream != null) {
                subscription.cancel();
                Operators.reportSubscriptionSet();
                return;
            }
            upstream = subscription;
            if (inCallerContext()) {
                actual.onSubscribe(this);
            } else {
                callerContext.propagate(() -> actual.onSubscribe(this));
            }
        }

        @Override
        public void onNext(T item) {
            Objects.requireNonNull(item, "item");
            if (done) {
                Operators.onNextDropped(item, currentContext());
                return;
            }
            if (inCallerContext()) {
                actual.onNext(item);
            } else {
                callerContext.propagate(() -> actual.onNext(item));
            }
        }

        @Override
        public void onError(Throwable throwable) {
            Objects.requireNonNull(throwable, "throwable");
            if (done) {
                Operators.onErrorDropped(throwable, currentContext());
                return;
            }
            done = true;
            if (inCallerContext()) {
                actual.onError(throwable);
            } else {
                callerContext.propagate(() -> actual.onError(throwable));
            }
        }

        @Override
        public void onComplete() {
            if (done) {
                return;
            }
            done = true;
            if (inCallerContext()) {
                actual.onComplete();
            } else {
                callerContext.propagate(actual::onComplete);
            }
        }

        @Override
        public void request(long n) {
            Subscription subscription = Objects.requireNonNull(upstream);
            if (runAsContext.isBound()) {
                subscription.request(n);
            } else {
                runAsContext.propagate(() -> subscription.request(n));
            }
        }

        @Override
        public void cancel() {
            done = true;
            Subscription subscription = Objects.requireNonNull(upstream);
            if (runAsContext.isBound()) {
                subscription.cancel();
            } else {
                runAsContext.propagate(subscription::cancel);
            }
        }

        /**
         * Runs a consumer the caller registered in the Reactor context with the caller's context bound.
         */
        private final class CallerConsumer implements Consumer<Object> {
            private final Consumer<Object> hook;

            private CallerConsumer(Consumer<Object> hook) {
                this.hook = hook;
            }

            @Override
            public void accept(Object value) {
                callerContext.propagate(() -> hook.accept(value));
            }
        }

        /**
         * Runs a function the caller registered in the Reactor context with the caller's context bound. It is also a
         * {@link BiPredicate}, because Reactor tests an error strategy before applying it: the test is delegated to
         * the caller's strategy when it is a predicate, so {@code onErrorContinue} with a predicate keeps deciding
         * which errors it resumes from. Reactor calls a strategy wrapped this way with an empty context, which the
         * strategies of its public operators ignore.
         */
        private final class CallerFunction implements BiFunction<Throwable, Object, Throwable>, BiPredicate<Throwable, Object> {
            private final BiFunction<Throwable, Object, Throwable> hook;

            private CallerFunction(BiFunction<Throwable, Object, Throwable> hook) {
                this.hook = hook;
            }

            @Override
            public @Nullable Throwable apply(Throwable throwable, @Nullable Object value) {
                return callerContext.propagate(() -> hook.apply(throwable, value));
            }

            @Override
            @SuppressWarnings("unchecked")
            public boolean test(Throwable throwable, @Nullable Object value) {
                if (hook instanceof BiPredicate<?, ?> predicate) {
                    BiPredicate<Throwable, Object> callerPredicate = (BiPredicate<Throwable, Object>) predicate;
                    return callerContext.propagate(() -> callerPredicate.test(throwable, value));
                }
                return true;
            }
        }

        /**
         * A downstream Reactor context and the context offered upstream for it. One immutable holder,
         * so a racing read sees a consistent pair.
         *
         * @param downstream The downstream Reactor context
         * @param context The Reactor context offered to the method's operators
         */
        private record AugmentedContext(Context downstream, Context context) {
        }
    }
}
