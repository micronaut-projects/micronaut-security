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

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Introspected;
import io.micronaut.core.beans.BeanIntrospection;
import io.micronaut.security.html.validation.NotHtml;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import io.micronaut.validation.validator.Validator;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.ConstraintViolationException;
import jakarta.validation.constraints.Size;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises the declared targets of {@link NotHtml} and asserts that each value is reported once. Micronaut Validation
 * does not support composed constraints ({@code @Constraint(validatedBy = {})}), so {@code ANNOTATION_TYPE} is
 * exercised with Hibernate Validator only.
 */
@Property(name = "spec.name", value = "NotHtmlTargetsTest")
@MicronautTest(startApplication = false)
class NotHtmlTargetsTest {

    @Inject
    Validator validator;

    @Inject
    PlayerService playerService;

    @Test
    void fieldAndGetterAnnotatedReportOnce() {
        Set<ConstraintViolation<Player>> violations = validator.validate(new Player("<b>Magnus</b>"));

        assertEquals(1, violations.size());
        assertEquals("name", violations.iterator().next().getPropertyPath().toString());
        assertTrue(validator.validate(new Player("Magnus")).isEmpty());
    }

    @Test
    void returnValueIsValidated() {
        assertEquals("Magnus", playerService.nickname("Magnus"));

        ConstraintViolationException e = assertThrows(ConstraintViolationException.class, () -> playerService.nickname("<b>Magnus</b>"));

        assertEquals(1, e.getConstraintViolations().size());
        assertEquals("must not contain HTML", e.getConstraintViolations().iterator().next().getMessage());
    }

    @Test
    void constructorParameterIsValidated() {
        BeanIntrospection<Club> introspection = BeanIntrospection.getIntrospection(Club.class);

        assertEquals(1, validator.forExecutables().validateConstructorParameters(introspection, new Object[] {"<b>Club</b>"}).size());
        assertTrue(validator.forExecutables().validateConstructorParameters(introspection, new Object[] {"Club"}).isEmpty());
    }

    @Test
    void constraintInAGroupAppliesOnlyToThatGroup() {
        Team team = new Team("<b>Team</b>");

        assertTrue(validator.validate(team).isEmpty());
        assertEquals(1, validator.validate(team, Strict.class).size());
    }

    @Test
    void sizeDoesNotPreventNotHtmlFromRunning() {
        Set<ConstraintViolation<Bio>> violations = validator.validate(new Bio("<b>" + "x".repeat(20) + "</b>"));

        assertEquals(2, violations.size());
        assertTrue(violations.stream().anyMatch(violation -> violation.getMessage().equals("must not contain HTML")));
    }

    @Introspected
    record Bio(@Size(max = 10) @NotHtml String text) {
    }

    @Introspected
    static class Player {
        @NotHtml
        private final String name;

        Player(String name) {
            this.name = name;
        }

        @NotHtml
        public String getName() {
            return name;
        }
    }

    @Introspected
    static class Club {
        private final String name;

        Club(@NotHtml String name) {
            this.name = name;
        }

        public String getName() {
            return name;
        }
    }

    @Introspected
    record Team(@NotHtml(groups = Strict.class) String name) {
    }

    interface Strict {
    }

    @Requires(property = "spec.name", value = "NotHtmlTargetsTest")
    @Singleton
    static class PlayerService {
        @NotHtml
        String nickname(String nickname) {
            return nickname;
        }
    }
}
