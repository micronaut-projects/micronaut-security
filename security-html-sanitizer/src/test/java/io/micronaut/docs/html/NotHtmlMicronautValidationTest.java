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
package io.micronaut.docs.html;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.StaticMessageSource;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Introspected;
import io.micronaut.core.beans.BeanIntrospector;
import io.micronaut.security.html.validation.NotHtml;
import io.micronaut.security.html.validation.NotHtmlValidator;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import io.micronaut.validation.validator.Validator;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.ConstraintViolationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Property(name = "spec.name", value = "NotHtmlMicronautValidationTest")
@MicronautTest(startApplication = false)
class NotHtmlMicronautValidationTest {

    private static final String MESSAGE_TEMPLATE = "{io.micronaut.security.html.validation.NotHtml.message}";

    @Inject
    Validator validator;

    @Inject
    TournamentService tournamentService;

    @Test
    void plainTextIsValid() {
        TournamentCreate tournament = new TournamentCreate("O'Brien Open", "Torre & Alfil, Sub-14 (<1800)", List.of("AT&T", "a < b"));

        assertTrue(validator.validate(tournament).isEmpty());
    }

    @Test
    void nullDescriptionIsValid() {
        assertTrue(validator.validate(new TournamentCreate("Open", null, List.of())).isEmpty());
    }

    @Test
    void htmlInARecordComponentIsInvalid() {
        Set<ConstraintViolation<TournamentCreate>> violations = validator.validate(new TournamentCreate("<b>Open</b>", null, List.of()));

        assertEquals(1, violations.size());
        ConstraintViolation<TournamentCreate> violation = violations.iterator().next();
        assertEquals("must not contain HTML", violation.getMessage());
        assertEquals(MESSAGE_TEMPLATE, violation.getMessageTemplate());
        assertEquals("name", violation.getPropertyPath().toString());
    }

    @Test
    void htmlInAListElementIsInvalid() {
        Set<ConstraintViolation<TournamentCreate>> violations = validator.validate(
            new TournamentCreate("Open", null, List.of("blitz", "<script>alert(1)</script>")));

        assertEquals(1, violations.size());
        ConstraintViolation<TournamentCreate> violation = violations.iterator().next();
        assertEquals("must not contain HTML", violation.getMessage());
        assertTrue(violation.getPropertyPath().toString().startsWith("tags[1]"), violation.getPropertyPath().toString());
    }

    @Test
    void htmlInAMethodParameterIsInvalid() {
        assertEquals("Open", tournamentService.rename("Open"));

        ConstraintViolationException e = assertThrows(ConstraintViolationException.class, () -> tournamentService.rename("<b>Open</b>"));

        assertEquals(1, e.getConstraintViolations().size());
        assertEquals("must not contain HTML", e.getConstraintViolations().iterator().next().getMessage());
    }

    @Test
    void applicationMessageSourceOverridesTheMessage() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", "NotHtmlMicronautValidationTestOverride"))) {
            Set<ConstraintViolation<TournamentCreate>> violations = context.getBean(Validator.class)
                .validate(new TournamentCreate("<b>Open</b>", null, List.of()));

            assertEquals(1, violations.size());
            assertEquals("must be plain text", violations.iterator().next().getMessage());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"micronaut.security.enabled", "micronaut.security.html-sanitizer.enabled"})
    void validatesWhenSecurityOrTheModuleIsDisabled(String property) {
        try (ApplicationContext context = ApplicationContext.run(Map.of(property, false))) {
            Validator disabledValidator = context.getBean(Validator.class);
            Set<ConstraintViolation<TournamentCreate>> violations = disabledValidator
                .validate(new TournamentCreate("<b>Open</b>", null, List.of()));

            assertEquals(1, violations.size());
            ConstraintViolation<TournamentCreate> violation = violations.iterator().next();
            assertEquals("name", violation.getPropertyPath().toString());
            // Accepted limitation: the module bundle is a bean of the disabled package, so the raw key is shown.
            assertEquals(MESSAGE_TEMPLATE, violation.getMessage());
            assertTrue(disabledValidator.validate(new TournamentCreate("Open", null, List.of())).isEmpty());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"micronaut.security.enabled", "micronaut.security.html-sanitizer.enabled"})
    void applicationMessageSourceAppliesWhenSecurityOrTheModuleIsDisabled(String property) {
        try (ApplicationContext context = ApplicationContext.run(Map.of(property, false, "spec.name", "NotHtmlMicronautValidationTestOverride"))) {
            Set<ConstraintViolation<TournamentCreate>> violations = context.getBean(Validator.class)
                .validate(new TournamentCreate("<b>Open</b>", null, List.of()));

            assertEquals(1, violations.size());
            assertEquals("must be plain text", violations.iterator().next().getMessage());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"micronaut.security.enabled", "micronaut.security.html-sanitizer.enabled"})
    void messageAttributeAppliesWhenSecurityOrTheModuleIsDisabled(String property) {
        try (ApplicationContext context = ApplicationContext.run(Map.of(property, false))) {
            Set<ConstraintViolation<Player>> violations = context.getBean(Validator.class).validate(new Player("<b>Magnus</b>"));

            assertEquals(1, violations.size());
            assertEquals("must be plain text", violations.iterator().next().getMessage());
        }
    }

    @Test
    void validatorIsReachedThroughItsIntrospection() {
        assertInstanceOf(NotHtmlValidator.class, BeanIntrospector.SHARED.getIntrospection(NotHtmlValidator.class).instantiate());
    }

    @Introspected
    record Player(@NotHtml(message = "must be plain text") String name) {
    }

    @Requires(property = "spec.name", value = "NotHtmlMicronautValidationTest")
    @Singleton
    static class TournamentService {
        String rename(@NotHtml String name) {
            return name;
        }
    }

    @Requires(property = "spec.name", value = "NotHtmlMicronautValidationTestOverride")
    @Singleton
    static class ApplicationMessages extends StaticMessageSource {
        ApplicationMessages() {
            addMessage("io.micronaut.security.html.validation.NotHtml.message", "must be plain text");
        }
    }
}
