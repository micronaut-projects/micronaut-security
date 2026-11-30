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
package io.micronaut.security.indieauth;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.exceptions.BeanInstantiationException;
import io.micronaut.context.exceptions.ConfigurationException;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An invalid client identifier or scope list fails the creation of the client.
 */
class IndieAuthClientConfigurationTest {

    private static Map<String, Object> properties(String clientId, String scopes) {
        return Map.of(
            "micronaut.security.authentication", "cookie",
            "micronaut.security.token.jwt.signatures.secret.generator.secret", "test-fixture-not-a-secret-test-fixture-not-a-secret",
            "micronaut.security.indieauth.client-id", clientId,
            "micronaut.security.indieauth.scopes", scopes);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.example/", "http://app.example/", "https://app.example:8443/login", "http://127.0.0.1:8080/", "http://[::1]/"})
    void validClientId(String clientId) {
        try (ApplicationContext context = ApplicationContext.run(properties(clientId, "profile"))) {
            assertEquals("indieauth", context.getBean(IndieAuthClient.class).getName());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "app.example", "ftp://app.example/", "https://app.example", "https://user@app.example/",
        "https://app.example/#x", "https://app.example/a/../", "https://10.0.0.1/", "https://[fd00::1]/", "https://app example/"})
    void invalidClientId(String clientId) {
        assertConfigurationException(properties(clientId, "profile"), "client-id");
    }

    @ParameterizedTest
    @ValueSource(strings = {"email", "openid", "profile,create"})
    void invalidScopes(String scopes) {
        assertConfigurationException(properties("https://app.example/", scopes), "scopes");
    }

    private static void assertConfigurationException(Map<String, Object> properties, String property) {
        try (ApplicationContext context = ApplicationContext.run(properties)) {
            BeanInstantiationException e = assertThrows(BeanInstantiationException.class, () -> context.getBean(IndieAuthClient.class));
            Throwable cause = e;
            while (cause.getCause() != null && !(cause instanceof ConfigurationException)) {
                cause = cause.getCause();
            }
            assertInstanceOf(ConfigurationException.class, cause);
            assertTrue(cause.getMessage().contains(property), cause.getMessage());
        }
    }
}
