package io.micronaut.security.oauth2.endpoint.authorization.pkce;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.exceptions.BeanInstantiationException;
import io.micronaut.context.exceptions.ConfigurationException;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultCodeChallengeVerifierResolverTest {

    private static final String PROPERTY = "micronaut.security.endpoints.oauth.server.code-challenge-methods-supported";

    @Test
    void onlyS256IsAcceptedByDefault() {
        try (ApplicationContext context = ApplicationContext.run()) {
            CodeChallengeVerifierResolver resolver = context.getBean(CodeChallengeVerifierResolver.class);
            assertEquals(List.of("S256"), resolver.getCodeChallengeMethodsSupported());
            assertInstanceOf(S256CodeChallengeVerifier.class, resolver.find("S256"));
            assertNull(resolver.find("plain"), "plain has a bean but is not configured, so it must not be accepted");
        }
    }

    @Test
    void configuredMethodsAreAcceptedInTheConfiguredOrder() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PROPERTY, List.of("plain", "S256")))) {
            CodeChallengeVerifierResolver resolver = context.getBean(CodeChallengeVerifierResolver.class);
            assertEquals(List.of("plain", "S256"), resolver.getCodeChallengeMethodsSupported());
            assertInstanceOf(PlainCodeChallengeVerifier.class, resolver.find("plain"));
            assertInstanceOf(S256CodeChallengeVerifier.class, resolver.find("S256"));
        }
    }

    @Test
    void plainOnlyRejectsS256() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PROPERTY, List.of("plain")))) {
            CodeChallengeVerifierResolver resolver = context.getBean(CodeChallengeVerifierResolver.class);
            assertNull(resolver.find("S256"));
        }
    }

    @Test
    void anEmptyListAcceptsNoMethod() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PROPERTY, List.of()))) {
            CodeChallengeVerifierResolver resolver = context.getBean(CodeChallengeVerifierResolver.class);
            assertTrue(resolver.getCodeChallengeMethodsSupported().isEmpty());
            assertNull(resolver.find("S256"));
            assertNull(resolver.find("plain"));
        }
    }

    @Test
    void methodNamesAreCaseSensitive() {
        try (ApplicationContext context = ApplicationContext.run()) {
            CodeChallengeVerifierResolver resolver = context.getBean(CodeChallengeVerifierResolver.class);
            assertNull(resolver.find("s256"));
            assertNull(resolver.find(null));
        }
    }

    @Test
    void duplicatedMethodsArePublishedOnce() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PROPERTY, List.of("S256", "S256")))) {
            assertEquals(List.of("S256"), context.getBean(CodeChallengeVerifierResolver.class).getCodeChallengeMethodsSupported());
        }
    }

    @Test
    void anUnknownMethodFailsAtStartup() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PROPERTY, List.of("S256", "S512")))) {
            BeanInstantiationException e = assertThrows(BeanInstantiationException.class, () -> context.getBean(CodeChallengeVerifierResolver.class));
            ConfigurationException cause = assertInstanceOf(ConfigurationException.class, e.getCause());
            assertTrue(cause.getMessage().contains("'S512'"));
        }
    }
}
