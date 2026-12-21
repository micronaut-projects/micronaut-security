package io.micronaut.docs.html;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.StaticMessageSource;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Introspected;
import io.micronaut.security.html.validation.NotHtml;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.validation.Constraint;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.ConstraintViolationException;
import jakarta.validation.Payload;
import jakarta.validation.Validator;
import jakarta.validation.constraints.Size;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.reflect.Constructor;
import java.util.Map;
import java.util.Set;

import static java.lang.annotation.ElementType.FIELD;
import static java.lang.annotation.ElementType.METHOD;
import static java.lang.annotation.ElementType.PARAMETER;
import static java.lang.annotation.ElementType.RECORD_COMPONENT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Declared targets, messages and disabled modules of {@link NotHtml} under Hibernate Validator.
 */
@Property(name = "spec.name", value = "NotHtmlHibernateTargetsTest")
@MicronautTest(startApplication = false)
class NotHtmlHibernateTargetsTest {

    private static final String KEY = "io.micronaut.security.html.validation.NotHtml.message";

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
    void methodParameterAndReturnValueAreValidated() {
        assertEquals("Magnus", playerService.nickname("Magnus"));

        ConstraintViolationException parameter = assertThrows(ConstraintViolationException.class, () -> playerService.rename("<b>Magnus</b>"));
        assertEquals(1, parameter.getConstraintViolations().size());
        assertEquals("must not contain HTML", parameter.getConstraintViolations().iterator().next().getMessage());

        ConstraintViolationException returned = assertThrows(ConstraintViolationException.class, () -> playerService.nickname("<b>Magnus</b>"));
        assertEquals(1, returned.getConstraintViolations().size());
        assertEquals("must not contain HTML", returned.getConstraintViolations().iterator().next().getMessage());
    }

    @Test
    void constructorParameterIsValidated() throws NoSuchMethodException {
        Constructor<Club> constructor = Club.class.getDeclaredConstructor(String.class);

        assertEquals(1, validator.forExecutables().validateConstructorParameters(constructor, new Object[] {"<b>Club</b>"}).size());
        assertTrue(validator.forExecutables().validateConstructorParameters(constructor, new Object[] {"Club"}).isEmpty());
    }

    @Test
    void composedConstraintAppliesNotHtml() {
        Set<ConstraintViolation<Arbiter>> violations = validator.validate(new Arbiter("<b>Ana</b>"));

        assertEquals(1, violations.size());
        assertEquals("must not contain HTML", violations.iterator().next().getMessage());
        assertTrue(validator.validate(new Arbiter("Ana")).isEmpty());
    }

    @Test
    void constraintInAGroupAppliesOnlyToThatGroup() {
        Team team = new Team("<b>Team</b>");

        assertTrue(validator.validate(team).isEmpty());
        assertEquals(1, validator.validate(team, Strict.class).size());
    }

    @Test
    void messageAttributeOverridesTheMessage() {
        Set<ConstraintViolation<Pseudonym>> violations = validator.validate(new Pseudonym("<b>X</b>"));

        assertEquals(1, violations.size());
        assertEquals("must be plain text", violations.iterator().next().getMessage());
    }

    @Test
    void applicationMessageSourceOverridesTheMessage() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", "NotHtmlHibernateTargetsTestOverride"))) {
            Set<ConstraintViolation<Player>> violations = context.getBean(Validator.class).validate(new Player("<b>Magnus</b>"));

            assertEquals(1, violations.size());
            assertEquals("must be plain text", violations.iterator().next().getMessage());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"micronaut.security.enabled", "micronaut.security.html-sanitizer.enabled"})
    void validatesWithTheRawKeyWhenSecurityOrTheModuleIsDisabled(String property) {
        try (ApplicationContext context = ApplicationContext.run(Map.of(property, false))) {
            Validator disabledValidator = context.getBean(Validator.class);
            Set<ConstraintViolation<Player>> violations = disabledValidator.validate(new Player("<b>Magnus</b>"));

            assertEquals(1, violations.size());
            assertEquals("{" + KEY + "}", violations.iterator().next().getMessage());
            assertEquals("must be plain text", disabledValidator.validate(new Pseudonym("<b>X</b>")).iterator().next().getMessage());
            assertTrue(disabledValidator.validate(new Player("Magnus")).isEmpty());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"micronaut.security.enabled", "micronaut.security.html-sanitizer.enabled"})
    void applicationMessageSourceAppliesWhenSecurityOrTheModuleIsDisabled(String property) {
        try (ApplicationContext context = ApplicationContext.run(Map.of(property, false, "spec.name", "NotHtmlHibernateTargetsTestOverride"))) {
            Set<ConstraintViolation<Player>> violations = context.getBean(Validator.class).validate(new Player("<b>Magnus</b>"));

            assertEquals(1, violations.size());
            assertEquals("must be plain text", violations.iterator().next().getMessage());
        }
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
    record Arbiter(@PlainTextName String name) {
    }

    @Introspected
    record Team(@NotHtml(groups = Strict.class) String name) {
    }

    @Introspected
    record Pseudonym(@NotHtml(message = "must be plain text") String name) {
    }

    interface Strict {
    }

    @NotHtml
    @Size(max = 100)
    @Constraint(validatedBy = {})
    @Retention(RetentionPolicy.RUNTIME)
    @Target({METHOD, FIELD, PARAMETER, RECORD_COMPONENT})
    @interface PlainTextName {
        String message() default "must be a plain-text name";

        Class<?>[] groups() default {};

        Class<? extends Payload>[] payload() default {};
    }

    @Requires(property = "spec.name", value = "NotHtmlHibernateTargetsTest")
    @Singleton
    static class PlayerService {
        String rename(@NotHtml String name) {
            return name;
        }

        @NotHtml
        String nickname(String nickname) {
            return nickname;
        }
    }

    @Requires(property = "spec.name", value = "NotHtmlHibernateTargetsTestOverride")
    @Singleton
    static class ApplicationMessages extends StaticMessageSource {
        ApplicationMessages() {
            addMessage(KEY, "must be plain text");
        }
    }
}
