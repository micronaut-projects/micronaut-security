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

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.security.annotation.RunAs;
import io.micronaut.security.context.SecurityContextHolder;
import io.micronaut.security.context.ServerRequestContextSecurityContextSupplier;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A {@code @RunAs} method returning a {@link CompletionStage} gives the caller a new future rather than the method's
 * own. Cancelling that future, or completing it from outside, still reaches the method's own future, as it did when
 * the method's future itself was returned, and the callbacks the method attached to its future run as the run-as
 * authentication, while the caller keeps its own.
 */
class RunAsCompletionStageCancelTest {

    private static final String SPEC_NAME = "RunAsCompletionStageCancelTest";
    private static final String RUN_AS = "system|true";
    private static final String CALLER = "alice|false";
    private static final String NONE = "none|false";

    private final PropagatedContext alice = ServerRequestContextSecurityContextSupplier.withAuthentication(
        Authentication.build("alice", List.of("ROLE_USER"))
    );

    private ApplicationContext context;
    private StageService service;

    @BeforeEach
    void start() {
        assertFalse(PropagatedContext.exists(), "the test thread must not have a propagated context");
        context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME));
        service = context.getBean(StageService.class);
    }

    @AfterEach
    void stop() {
        context.close();
    }

    @Test
    void cancellingTheReturnedFutureCancelsTheMethodFutureAsRunAs() throws Exception {
        Probe probe = new Probe();
        CompletableFuture<String> returned = alice.propagate(() -> service.pending(probe));
        CompletableFuture<String> callerDependent = returned.handle((value, throwable) -> identity());

        String callerAfterCancel = alice.propagate(() -> {
            assertTrue(returned.cancel(true));
            return identity();
        });

        assertTrue(probe.own.isCancelled(), "cancelling the returned future cancels the method's own future");
        assertEquals(RUN_AS, probe.callback.get(10, TimeUnit.SECONDS),
            "a callback the method attached to its own future runs as the run-as authentication");
        assertEquals(CALLER, callerDependent.get(10, TimeUnit.SECONDS),
            "the caller's dependent runs as the caller");
        assertEquals(CALLER, callerAfterCancel, "no run-as authentication remains bound after the cancel");
        assertFalse(PropagatedContext.exists());
    }

    @Test
    void timeoutOfTheReturnedFutureCompletesTheMethodFutureAsRunAs() throws Exception {
        Probe probe = new Probe();
        CompletableFuture<String> returned = alice.propagate(() -> service.pending(probe));
        CompletableFuture<String> callerDependent = returned.handle((value, throwable) -> identity());

        returned.orTimeout(1, TimeUnit.MILLISECONDS);

        assertEquals(RUN_AS, probe.callback.get(10, TimeUnit.SECONDS));
        assertInstanceOf(TimeoutException.class, probe.own.exceptionNow(),
            "the timeout of the returned future reaches the method's own future");
        assertEquals(NONE, callerDependent.get(10, TimeUnit.SECONDS),
            "the timeout thread has no authentication, and the caller's dependent never sees the run-as one");
    }

    @Test
    void completingTheReturnedFutureCompletesTheMethodFutureAsRunAs() throws Exception {
        Probe failed = new Probe();
        CompletableFuture<String> failedReturned = alice.propagate(() -> service.pending(failed));
        IllegalStateException failure = new IllegalStateException("caller");
        assertTrue(failedReturned.completeExceptionally(failure));
        assertSame(failure, failed.own.exceptionNow());
        assertEquals(RUN_AS, failed.callback.get(10, TimeUnit.SECONDS));
        assertFalse(PropagatedContext.exists(), "no run-as context remains bound after the forwarded completion");

        Probe completed = new Probe();
        CompletableFuture<String> completedReturned = alice.propagate(() -> service.pending(completed));
        assertTrue(completedReturned.complete("caller"));
        assertEquals("caller", completed.own.join());
        assertEquals(RUN_AS, completed.callback.get(10, TimeUnit.SECONDS));
        assertFalse(PropagatedContext.exists());
    }

    @Test
    void completionOfTheMethodFutureStillReachesTheCaller() throws Exception {
        Probe probe = new Probe();
        CompletableFuture<String> returned = alice.propagate(() -> service.pending(probe));
        CompletableFuture<String> callerDependent = returned.thenApply(value -> value + "|" + identity());

        alice.propagate(() -> probe.own.complete("value"));

        assertEquals("value|" + CALLER, callerDependent.get(10, TimeUnit.SECONDS));
        assertEquals("value", probe.own.join());
        assertFalse(returned.cancel(true), "a completed future cannot be cancelled");
        assertFalse(probe.own.isCancelled());
    }

    @Test
    void cancellingTheReturnedFutureOfAMinimalStageLeavesTheMethodStageRunning() {
        Probe probe = new Probe();
        CompletableFuture<String> returned = alice.propagate(() -> service.minimal(probe)).toCompletableFuture();

        assertTrue(returned.cancel(true));

        assertFalse(probe.own.isDone(), "a minimal stage hands out a copy, so the cancel cannot reach the method's stage");
        assertFalse(probe.callback.isDone());
        assertFalse(PropagatedContext.exists());
        assertTrue(probe.own.complete("value"));
        assertTrue(returned.isCancelled());
    }

    @Test
    void stageWithoutCompletableFutureSupportCompletesAndIgnoresTheCancel() throws Exception {
        Probe cancelled = new Probe();
        CompletableFuture<String> cancelledReturned = alice.propagate(() -> service.unsupported(cancelled))
            .toCompletableFuture();
        assertTrue(cancelledReturned.cancel(true));
        assertFalse(cancelled.own.isDone());
        assertFalse(PropagatedContext.exists());

        Probe completed = new Probe();
        CompletableFuture<String> completedReturned = alice.propagate(() -> service.unsupported(completed))
            .toCompletableFuture();
        completed.own.complete("value");
        assertEquals("value", completedReturned.get(10, TimeUnit.SECONDS));
    }

    private static String identity() {
        Authentication authentication = SecurityContextHolder.getSecurityContext().getAuthentication();
        return authentication == null
            ? NONE
            : authentication.getName() + "|" + authentication.getRoles().contains("ROLE_HR");
    }

    /**
     * Holds the method's own future, and what a callback the method attached to it saw when it completed.
     */
    static final class Probe {
        private final CompletableFuture<String> callback = new CompletableFuture<>();
        private CompletableFuture<String> own;
    }

    /**
     * A stage whose {@link #toCompletableFuture()} is not supported.
     *
     * @param <T> The value type
     */
    static final class NoCompletableFutureStage<T> extends CompletableFuture<T> {
        @Override
        public CompletableFuture<T> toCompletableFuture() {
            throw new UnsupportedOperationException();
        }
    }

    @RunAs(name = "system", roles = "ROLE_HR")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class StageService {

        CompletableFuture<String> pending(Probe probe) {
            return attach(probe, new CompletableFuture<>());
        }

        CompletionStage<String> minimal(Probe probe) {
            return attach(probe, new CompletableFuture<>()).minimalCompletionStage();
        }

        CompletionStage<String> unsupported(Probe probe) {
            return attach(probe, new NoCompletableFutureStage<>());
        }

        private static CompletableFuture<String> attach(Probe probe, CompletableFuture<String> own) {
            probe.own = own;
            own.whenComplete((value, throwable) -> probe.callback.complete(identity()));
            return own;
        }
    }
}
