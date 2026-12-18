package io.micronaut.security.graal;

import io.micronaut.core.annotation.Introspected;
import io.micronaut.security.html.validation.NotHtml;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import io.micronaut.validation.validator.Validator;
import jakarta.inject.Inject;
import jakarta.validation.ConstraintViolation;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(startApplication = false)
class NotHtmlTest {

    @Inject
    Validator validator;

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

    @Introspected
    record Tournament(@NotHtml String name, List<@NotHtml String> tags) {
    }
}
