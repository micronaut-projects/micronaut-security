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

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.context.ApplicationContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Configurations in which sign-in cannot work are reported at startup.
 */
class IndieAuthStartupCheckTest {

    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private final List<Logger> loggers = List.of(
        (Logger) LoggerFactory.getLogger(IndieAuthStartupCheck.class),
        (Logger) LoggerFactory.getLogger(IndieAuthClient.class));

    @BeforeEach
    void attach() {
        appender.start();
        loggers.forEach(logger -> logger.addAppender(appender));
    }

    @AfterEach
    void detach() {
        loggers.forEach(logger -> logger.detachAppender(appender));
    }

    private List<String> run(Map<String, Object> properties) {
        Map<String, Object> configuration = new HashMap<>(Map.of(
            "micronaut.security.token.jwt.signatures.secret.generator.secret", "test-fixture-not-a-secret-test-fixture-not-a-secret",
            "micronaut.security.indieauth.client-id", "https://app.example/"));
        configuration.putAll(properties);
        configuration.values().removeIf(IndieAuthApp.REMOVE::equals);
        try (ApplicationContext ignored = ApplicationContext.run(configuration)) {
            return appender.list.stream()
                .filter(event -> event.getLevel().isGreaterOrEqual(Level.WARN))
                .map(ILoggingEvent::getFormattedMessage)
                .toList();
        }
    }

    @Test
    void missingClientId() {
        List<String> messages = run(Map.of("micronaut.security.authentication", "cookie",
            "micronaut.security.indieauth.client-id", IndieAuthApp.REMOVE));
        assertEquals(1, messages.size());
        assertTrue(messages.getFirst().contains("client-id is not set"), messages.getFirst());
    }

    @Test
    void authenticationModeWithoutRedirectingLoginHandler() {
        List<String> messages = run(Map.of("micronaut.security.authentication", "bearer"));
        assertEquals(1, messages.size());
        assertTrue(messages.getFirst().contains("cookie or session"), messages.getFirst());
    }

    @Test
    void idTokenModeHasNoIndieAuthClient() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(
            "micronaut.security.authentication", "idtoken",
            "micronaut.security.indieauth.client-id", "https://app.example/"))) {
            assertFalse(context.containsBean(IndieAuthClient.class));
        }
        List<String> messages = run(Map.of("micronaut.security.authentication", "idtoken"));
        assertTrue(messages.stream().anyMatch(message -> message.contains("cookie or session")), messages.toString());
    }

    @Test
    void missingStateIsReportedAtStartup() {
        List<String> messages = run(Map.of("micronaut.security.authentication", "cookie",
            "micronaut.security.oauth2.state.enabled", false));
        assertEquals(1, messages.size());
        assertTrue(messages.getFirst().contains("micronaut.security.oauth2.state.enabled"), messages.getFirst());
    }

    @Test
    void developmentOptionsAreReported() {
        List<String> messages = run(Map.of("micronaut.security.authentication", "cookie",
            "micronaut.security.indieauth.allow-http", true,
            "micronaut.security.indieauth.allow-private-addresses", true,
            "micronaut.security.indieauth.allow-port", true));
        assertEquals(3, messages.size(), messages.toString());
        assertTrue(messages.get(0).contains("allow-http is set"), messages.get(0));
        assertTrue(messages.get(1).contains("allow-private-addresses is set") && messages.get(1).contains("cloud metadata"), messages.get(1));
        assertTrue(messages.get(2).contains("allow-port is set"), messages.get(2));
        assertTrue(messages.stream().allMatch(message -> message.contains("development only")));
    }

    @Test
    void workingConfigurationIsSilent() {
        assertEquals(List.of(), run(Map.of("micronaut.security.authentication", "cookie")));
    }

    @Test
    void noCheckWhenSecurityIsDisabled() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.enabled", false))) {
            assertFalse(context.containsBean(IndieAuthStartupCheck.class));
        }
    }
}
