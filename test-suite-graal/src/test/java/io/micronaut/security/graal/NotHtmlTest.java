package io.micronaut.security.graal;

import io.micronaut.context.MessageSource;
import io.micronaut.core.annotation.Introspected;
import io.micronaut.security.html.validation.NotHtml;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import io.micronaut.validation.validator.Validator;
import jakarta.inject.Inject;
import jakarta.validation.ConstraintViolation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Locale;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(startApplication = false)
class NotHtmlTest {

    @Inject
    Validator validator;

    @Inject
    MessageSource messageSource;

    private Locale defaultLocale;

    @BeforeEach
    void useEnglishMessages() {
        defaultLocale = Locale.getDefault();
        Locale.setDefault(Locale.ENGLISH);
    }

    @AfterEach
    void restoreDefaultLocale() {
        Locale.setDefault(defaultLocale);
    }

    @Test
    void plainTextIsValid() {
        assertTrue(validator.validate(new Tournament("O'Brien & Torre", List.of("a < b"))).isEmpty());
    }

    @Test
    void htmlIsInvalidWithTheBundleMessage() {
        Set<ConstraintViolation<Tournament>> violations = validator.validate(new Tournament("<b>Open</b>", List.of("<i>blitz</i>")));

        assertEquals(2, violations.size());
        violations.forEach(violation -> assertEquals("must not contain HTML", violation.getMessage()));
    }

    @Test
    void bundleMessageIsLocalized() {
        String key = "io.micronaut.security.html.validation.NotHtml.message";

        assertEquals("must not contain HTML", messageSource.getMessage(key, Locale.ENGLISH).orElseThrow());
        assertEquals("no debe contener HTML", messageSource.getMessage(key, Locale.forLanguageTag("es")).orElseThrow());
        assertEquals("darf kein HTML enthalten", messageSource.getMessage(key, Locale.forLanguageTag("de")).orElseThrow());
        assertEquals("ne doit pas contenir de HTML", messageSource.getMessage(key, Locale.forLanguageTag("fr")).orElseThrow());
        assertEquals("non deve contenere HTML", messageSource.getMessage(key, Locale.forLanguageTag("it")).orElseThrow());
        assertEquals("não deve conter HTML", messageSource.getMessage(key, Locale.forLanguageTag("pt")).orElseThrow());
        assertEquals("不能包含 HTML", messageSource.getMessage(key, Locale.forLanguageTag("zh")).orElseThrow());
    }

    @Test
    void doubleOpeningBracesAreInvalid() {
        assertEquals(1, validator.validate(new Tournament("Hello {{name}}", List.of())).size());
    }

    @Test
    void messageAttributeOverridesTheMessage() {
        Set<ConstraintViolation<Player>> violations = validator.validate(new Player("<b>Magnus</b>"));

        assertEquals(1, violations.size());
        assertEquals("must be plain text", violations.iterator().next().getMessage());
    }

    @Introspected
    record Player(@NotHtml(message = "must be plain text") String name) {
    }

    @Introspected
    record Tournament(@NotHtml String name, List<@NotHtml String> tags) {
    }
}
