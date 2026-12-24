package io.micronaut.security.oauth2.endpoint.authorization.pkce;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.BeanInstantiationException;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.inject.qualifiers.Qualifiers;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultCodeChallengeVerifierTest {

    private static final String SPEC_NAME = "DefaultCodeChallengeVerifierTest";
    private static final String PROPERTY = "micronaut.security.endpoints.oauth.server.code-challenge-methods-supported";

    /**
     * Example from <a href="https://www.rfc-editor.org/rfc/rfc7636#appendix-B">RFC 7636 Appendix B</a>.
     */
    private static final String RFC_CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String RFC_S256_CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Test
    void onlyS256IsAcceptedByDefault() {
        try (ApplicationContext context = ApplicationContext.run()) {
            CodeChallengeVerifier verifier = context.getBean(CodeChallengeVerifier.class);

            assertInstanceOf(DefaultCodeChallengeVerifier.class, verifier);
            assertEquals(List.of("S256"), verifier.getCodeChallengeMethodsSupported());
            assertTrue(verifier.isSupported("S256"));
            assertFalse(verifier.isSupported("plain"), "plain has a bean but is not configured, so it must not be accepted");
        }
    }

    @Test
    void configuredMethodsAreAcceptedInTheConfiguredOrder() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PROPERTY, List.of("plain", "S256")))) {
            CodeChallengeVerifier verifier = context.getBean(CodeChallengeVerifier.class);

            assertEquals(List.of("plain", "S256"), verifier.getCodeChallengeMethodsSupported());
            assertTrue(verifier.isSupported("plain"));
            assertTrue(verifier.isSupported("S256"));
        }
    }

    @Test
    void anEmptyListAcceptsNoMethod() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PROPERTY, List.of()))) {
            CodeChallengeVerifier verifier = context.getBean(CodeChallengeVerifier.class);

            assertTrue(verifier.getCodeChallengeMethodsSupported().isEmpty());
            assertFalse(verifier.isSupported("S256"));
            assertFalse(verifier.isSupported("plain"));
            assertFalse(verifier.verify(RFC_CODE_VERIFIER, RFC_S256_CODE_CHALLENGE, "S256"));
        }
    }

    @Test
    void methodNamesAreCaseSensitive() {
        CodeChallengeVerifier verifier = verifier("S256");

        assertFalse(verifier.isSupported("s256"));
        assertFalse(verifier.isSupported(null));
        assertFalse(verifier.verify(RFC_CODE_VERIFIER, RFC_S256_CODE_CHALLENGE, "s256"));
    }

    @Test
    void duplicatedConfiguredMethodsArePublishedOnce() {
        assertEquals(List.of("S256"), verifier("S256", "S256").getCodeChallengeMethodsSupported());
    }

    @Test
    void anUnknownConfiguredMethodFailsAtStartup() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PROPERTY, List.of("S256", "S512")))) {
            BeanInstantiationException e = assertThrows(BeanInstantiationException.class, () -> context.getBean(CodeChallengeVerifier.class));
            ConfigurationException cause = assertInstanceOf(ConfigurationException.class, e.getCause());
            assertTrue(cause.getMessage().contains("'S512'"));
        }
    }

    @Test
    void twoMethodBeansWithTheSameNameFailAtStartup() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME, "duplicate", "true"))) {
            BeanInstantiationException e = assertThrows(BeanInstantiationException.class, () -> context.getBean(CodeChallengeVerifier.class));
            assertTrue(e.getMessage().contains("Duplicate key S256"));
        }
    }

    @Test
    void aMethodBeanCanBeReplaced() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME, "replace", "true"))) {
            CodeChallengeVerifier verifier = context.getBean(CodeChallengeVerifier.class);

            assertEquals(List.of("S256"), verifier.getCodeChallengeMethodsSupported());
            assertInstanceOf(ReplacementS256.class, context.getBean(CodeChallengeMethod.class, Qualifiers.byName("S256")));
        }
    }

    @Test
    void aMethodBeanWhoseQualifierDiffersFromItsNameFailsAtStartup() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME, "unnamed", "true"))) {
            BeanInstantiationException e = assertThrows(BeanInstantiationException.class, () -> context.getBean(CodeChallengeVerifier.class));
            ConfigurationException cause = assertInstanceOf(ConfigurationException.class, e.getCause());
            assertTrue(cause.getMessage().contains("@Named(\"identity\")"));
        }
    }

    @Test
    void builtInMethodBeansAreQualifiedWithTheirName() {
        try (ApplicationContext context = ApplicationContext.run()) {
            for (String name : List.of("S256", "plain")) {
                assertEquals(name, context.getBean(CodeChallengeMethod.class, Qualifiers.byName(name)).getName());
            }
        }
    }

    @Test
    void s256AcceptsTheRfc7636Example() {
        assertTrue(verifier("S256").verify(RFC_CODE_VERIFIER, RFC_S256_CODE_CHALLENGE, "S256"));
    }

    @Test
    void s256AcceptsVerifiersFromTheS256Generator() {
        Pkce pkce = new S256PkceGenerator(new DefaultCodeVerifierGenerator(new PkceConfigurationProperties())).generate();

        assertTrue(verifier("S256").verify(pkce.getCodeVerifier(), pkce.getCodeChallenge(), pkce.getCodeChallengeMethod()));
    }

    @Test
    void s256RejectsAVerifierThatDoesNotMatch() {
        assertFalse(verifier("S256").verify(RFC_CODE_VERIFIER.replace('d', 'e'), RFC_S256_CODE_CHALLENGE, "S256"));
    }

    @Test
    void s256RejectsTheVerifierSentAsTheChallenge() {
        assertFalse(verifier("S256").verify(RFC_CODE_VERIFIER, RFC_CODE_VERIFIER, "S256"));
    }

    @Test
    void plainAcceptsAnEqualVerifierOnlyWhenItIsConfigured() {
        assertTrue(verifier("S256", "plain").verify(RFC_CODE_VERIFIER, RFC_CODE_VERIFIER, "plain"));
        assertFalse(verifier("S256").verify(RFC_CODE_VERIFIER, RFC_CODE_VERIFIER, "plain"));
    }

    @Test
    void plainRejectsAVerifierThatDoesNotMatch() {
        CodeChallengeVerifier verifier = verifier("plain");

        assertFalse(verifier.verify(RFC_CODE_VERIFIER, RFC_CODE_VERIFIER.replace('d', 'e'), "plain"));
        assertFalse(verifier.verify(RFC_CODE_VERIFIER, RFC_S256_CODE_CHALLENGE, "plain"));
    }

    @Test
    void theStoredMethodIsUsedAndNotAnotherSupportedOne() {
        // the code was issued for S256: sending the challenge as the verifier, which plain would accept, is rejected
        assertFalse(verifier("S256", "plain").verify(RFC_S256_CODE_CHALLENGE, RFC_S256_CODE_CHALLENGE, "S256"));
    }

    @Test
    void noCodeChallengeAndNoCodeVerifierPasses() {
        assertTrue(verifier("S256").verify(null, null, null));
    }

    @Test
    void aCodeVerifierWithoutAStoredCodeChallengeIsRejected() {
        CodeChallengeVerifier verifier = verifier("S256");

        assertFalse(verifier.verify(RFC_CODE_VERIFIER, null, null));
        assertFalse(verifier.verify(RFC_CODE_VERIFIER, null, "S256"));
        assertFalse(verifier.verify("", null, null));
    }

    @Test
    void aStoredCodeChallengeWithoutACodeVerifierIsRejected() {
        assertFalse(verifier("S256").verify(null, RFC_S256_CODE_CHALLENGE, "S256"));
    }

    @Test
    void aStoredMethodThatIsNoLongerSupportedIsRejected() {
        assertFalse(verifier("S256").verify(RFC_CODE_VERIFIER, RFC_CODE_VERIFIER, "plain"));
        assertFalse(verifier("S256").verify(RFC_CODE_VERIFIER, RFC_S256_CODE_CHALLENGE, null));
        assertFalse(verifier("S256").verify(RFC_CODE_VERIFIER, RFC_S256_CODE_CHALLENGE, "S512"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "",
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX",  // 42 characters
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEj+k", // '+' is not allowed
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEj k", // ' ' is not allowed
    })
    void malformedVerifiersAreRejectedEvenWhenTheyMatch(String codeVerifier) {
        CodeChallengeVerifier verifier = verifier("S256", "plain");

        assertFalse(verifier.verify(codeVerifier, codeVerifier, "plain"));
        assertFalse(verifier.verify(codeVerifier, S256PkceGenerator.hash(codeVerifier), "S256"));
    }

    @Test
    void tooLongVerifierIsRejectedEvenWhenItMatches() {
        CodeChallengeVerifier verifier = verifier("S256", "plain");
        String codeVerifier = "a".repeat(129);

        assertFalse(verifier.verify(codeVerifier, S256PkceGenerator.hash(codeVerifier), "S256"));
        assertFalse(verifier.verify(codeVerifier, codeVerifier, "plain"));
    }

    private static CodeChallengeVerifier verifier(String... methods) {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PROPERTY, List.of(methods)))) {
            return context.getBean(CodeChallengeVerifier.class);
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Requires(property = "duplicate", value = "true")
    @Singleton
    @jakarta.inject.Named("S256")
    static class DuplicateS256 implements CodeChallengeMethod {

        @Override
        @NonNull
        public String codeChallenge(@NonNull String codeVerifier) {
            return codeVerifier;
        }

        @Override
        public String getName() {
            return "S256";
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Requires(property = "unnamed", value = "true")
    @Singleton
    static class Unqualified implements CodeChallengeMethod {

        @Override
        public String codeChallenge(String codeVerifier) {
            return codeVerifier;
        }

        @Override
        public String getName() {
            return "identity";
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Requires(property = "replace", value = "true")
    @Replaces(S256CodeChallengeMethod.class)
    @Singleton
    @jakarta.inject.Named("S256")
    static class ReplacementS256 extends S256CodeChallengeMethod {
    }
}
