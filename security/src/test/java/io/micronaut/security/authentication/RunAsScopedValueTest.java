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
import io.micronaut.core.propagation.PropagatedContextConfiguration;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the {@code @RunAs} caller checks of {@link RunAsAsyncCallerTest} with {@code micronaut.propagation=scoped-value}.
 * The mode is a JVM-wide setting that the application context applies on start and resets on close, so this test
 * owns its context and checks that the default mode is back once the context is closed.
 */
class RunAsScopedValueTest {

    private static final String USERNAME = "employee";

    @Test
    void runAsIsScopedToTheMethodInScopedValueMode() {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of(
            "spec.name", "RunAsAsyncCallerTest",
            "micronaut.propagation", "scoped-value"
        ))) {
            assertEquals(PropagatedContextConfiguration.Mode.SCOPED_VALUE, PropagatedContextConfiguration.get());
            try (HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
                BlockingHttpClient client = httpClient.toBlocking();
                for (String path : List.of("/mono", "/publisher", "/publishOn", "/error", "/pendingStage",
                    "/stageCompletedOnRunAsThread", "/stageFailedOnRunAsThread", "/synchronous")) {
                    RunAsAsyncCallerTest.Observation observation = client.retrieve(
                        authenticated(path), RunAsAsyncCallerTest.Observation.class);
                    assertEquals(USERNAME, observation.name(), path);
                    assertFalse(observation.hr(), path);
                }
                List<RunAsAsyncCallerTest.Observation> flux = client.retrieve(
                    authenticated("/flux"), Argument.listOf(RunAsAsyncCallerTest.Observation.class));
                assertEquals(3, flux.size());
                flux.forEach(observation -> {
                    assertEquals(USERNAME, observation.name());
                    assertFalse(observation.hr());
                });
                for (String path : List.of("/body", "/defer", "/fromCallable", "/deferContextual", "/submittedTask")) {
                    assertTrue(client.retrieve(authenticated(path), Boolean.class), path);
                }
                RunAsAsyncCallerTest.OneAtATime oneAtATime = client.retrieve(
                    authenticated("/requestOneAtATime"), RunAsAsyncCallerTest.OneAtATime.class);
                assertEquals(List.of(true, true, true), oneAtATime.produced());
                oneAtATime.delivered().forEach(observation -> {
                    assertEquals(USERNAME, observation.name());
                    assertFalse(observation.hr());
                });
            }
        }
        assertEquals(PropagatedContextConfiguration.Mode.THREAD_LOCAL, PropagatedContextConfiguration.get(),
            "closing the context restores the default propagation mode for the other tests in this JVM");
    }

    private static HttpRequest<?> authenticated(String path) {
        return HttpRequest.GET("/runAsAsyncCaller" + path).basicAuth(USERNAME, "password");
    }
}
