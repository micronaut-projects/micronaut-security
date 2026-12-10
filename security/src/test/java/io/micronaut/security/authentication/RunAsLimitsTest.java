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
import io.micronaut.scheduling.annotation.Scheduled;
import io.micronaut.security.annotation.RunAs;
import io.micronaut.security.context.SecurityContextHolder;
import io.micronaut.security.context.ServerRequestContextSecurityContextSupplier;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pins the limits of {@code @RunAs} documented in the guide: where the run-as authentication does not reach, and
 * what a caller without an authentication, such as a scheduled job, sees after an asynchronous call.
 */
class RunAsLimitsTest {

    private static final String SPEC_NAME = "RunAsLimitsTest";
    private static final String NONE = "none";

    @Test
    void scheduledJobSeesNoAuthenticationInWorkChainedAfterAnAsynchronousCall() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME, "limits.scheduled", "true"))) {
            ScheduledCaller caller = context.getBean(ScheduledCaller.class);
            await().atMost(10, TimeUnit.SECONDS).until(() -> caller.observed.get() != null || caller.failure.get() != null);
            assertNull(caller.failure.get(), () -> "the scheduled job failed: " + caller.failure.get());
            assertEquals(List.of("system|none", "system|none"), caller.observed.get());
        }
    }

    @Test
    void runAsDoesNotReachCallbacksOnAFutureCompletedElsewhereNorThreadsWithoutPropagation() throws Exception {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME))) {
            LimitsService service = context.getBean(LimitsService.class);
            assertTrue(PropagatedContext.find().isEmpty());
            PropagatedContext alice = ServerRequestContextSecurityContextSupplier.withAuthentication(
                Authentication.build("alice", List.of("ROLE_USER"))
            );

            CompletableFuture<String> completedElsewhere = new CompletableFuture<>();
            CompletionStage<String> callback = alice.propagate(() -> service.attachCallback(completedElsewhere));
            Thread.ofPlatform().start(() -> completedElsewhere.complete("value")).join();
            assertEquals(NONE, callback.toCompletableFuture().get(10, TimeUnit.SECONDS));

            assertEquals(NONE, alice.propagate(service::commonPoolTask).toCompletableFuture().get(10, TimeUnit.SECONDS));

            CompletableFuture<String> pending = new CompletableFuture<>();
            CompletableFuture<String> asyncDependent = alice.propagate(() -> service.relay(pending)
                .thenApplyAsync(ignored -> currentName())
                .toCompletableFuture());
            pending.complete("value");
            assertEquals(NONE, asyncDependent.get(10, TimeUnit.SECONDS));
        }
    }

    private static String currentName() {
        Authentication authentication = SecurityContextHolder.getSecurityContext().getAuthentication();
        return authentication == null ? NONE : authentication.getName();
    }

    @RunAs(name = "system", roles = "ROLE_HR")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class LimitsService {

        Mono<String> name() {
            return Mono.fromCallable(RunAsLimitsTest::currentName);
        }

        CompletionStage<String> stageName() {
            return CompletableFuture.completedFuture(currentName());
        }

        CompletionStage<String> attachCallback(CompletableFuture<String> completedElsewhere) {
            return completedElsewhere.thenApply(ignored -> currentName());
        }

        CompletionStage<String> commonPoolTask() {
            return CompletableFuture.supplyAsync(RunAsLimitsTest::currentName);
        }

        CompletionStage<String> relay(CompletableFuture<String> pending) {
            return pending;
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Requires(property = "limits.scheduled", value = "true")
    @Singleton
    static class ScheduledCaller {
        private final LimitsService service;
        private final AtomicReference<List<String>> observed = new AtomicReference<>();
        private final AtomicReference<Throwable> failure = new AtomicReference<>();

        ScheduledCaller(LimitsService service) {
            this.service = service;
        }

        @Scheduled(initialDelay = "10ms", fixedDelay = "1h")
        void run() {
            try {
                String publisher = service.name().map(body -> body + "|" + currentName()).block(Duration.ofSeconds(10));
                String stage = service.stageName().thenApply(body -> body + "|" + currentName())
                    .toCompletableFuture()
                    .get(10, TimeUnit.SECONDS);
                observed.set(List.of(publisher, stage));
            } catch (Throwable t) {
                failure.set(t);
            }
        }
    }
}
