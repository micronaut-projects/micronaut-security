package io.micronaut.docs.html;

import io.micronaut.configuration.hibernate.validator.MicronautHibernateValidator;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Introspected;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.html.validation.NotHtml;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Valid;
import jakarta.validation.Validator;
import jakarta.validation.constraints.NotBlank;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Property(name = "spec.name", value = "NotHtmlHibernateValidatorTest")
@MicronautTest
class NotHtmlHibernateValidatorTest {

    @Inject
    Validator validator;

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Test
    void hibernateValidatorIsUsed() {
        assertInstanceOf(MicronautHibernateValidator.class, validator);
    }

    @Test
    void plainTextIsValid() {
        assertTrue(validator.validate(new TournamentCreate("O'Brien Open", "Torre & Alfil", List.of("AT&T", "a < b"))).isEmpty());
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
    void htmlInARequestBodyIsABadRequest() {
        BlockingHttpClient client = httpClient.toBlocking();
        assertEquals(HttpStatus.OK, client.exchange(HttpRequest.POST("/tournaments", new TournamentCreate("Open", null, List.of()))).getStatus());

        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(HttpRequest.POST("/tournaments", new TournamentCreate("<b>Open</b>", null, List.of())), Argument.STRING, Argument.STRING));

        assertEquals(HttpStatus.BAD_REQUEST, e.getStatus());
        String body = e.getResponse().getBody(String.class).orElseThrow();
        assertTrue(body.contains("tournament.name: must not contain HTML"), body);
    }

    @Introspected
    record TournamentCreate(
        @NotBlank @NotHtml String name,
        @Nullable @NotHtml String description,
        List<@NotHtml String> tags) {
    }

    @Requires(property = "spec.name", value = "NotHtmlHibernateValidatorTest")
    @Secured(SecurityRule.IS_ANONYMOUS)
    @Controller("/tournaments")
    static class TournamentController {
        @Post
        void create(@Body @Valid TournamentCreate tournament) {
        }
    }
}
