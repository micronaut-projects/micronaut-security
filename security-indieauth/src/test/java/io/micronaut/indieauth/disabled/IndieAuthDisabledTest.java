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
package io.micronaut.indieauth.disabled;

import io.micronaut.context.ApplicationContext;
import io.micronaut.security.indieauth.IndieAuthClient;
import io.micronaut.security.indieauth.IndieAuthConfiguration;
import io.micronaut.security.oauth2.client.OauthClient;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * The switches that disable IndieAuth. The test lives outside the gated packages, so its own beans are not disabled.
 */
class IndieAuthDisabledTest {

    static Stream<Map<String, Object>> disabled() {
        return Stream.of(
            Map.of("micronaut.security.indieauth.enabled", false),
            Map.of("micronaut.security.oauth2.enabled", false),
            Map.of("micronaut.security.enabled", false),
            Map.of("micronaut.security.indieauth.client-id", "<remove>"));
    }

    @ParameterizedTest
    @MethodSource("disabled")
    void noIndieAuthClient(Map<String, Object> switches) {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "micronaut.security.authentication", "cookie",
            "micronaut.security.token.jwt.signatures.secret.generator.secret", "test-fixture-not-a-secret-test-fixture-not-a-secret",
            "micronaut.security.indieauth.client-id", "https://app.example/"));
        properties.putAll(switches);
        properties.values().removeIf("<remove>"::equals);
        try (ApplicationContext context = ApplicationContext.run(properties)) {
            assertFalse(context.containsBean(IndieAuthClient.class));
            assertFalse(context.getBeansOfType(OauthClient.class).stream().anyMatch(client -> IndieAuthConfiguration.CLIENT_NAME.equals(client.getName())));
        }
    }
}
