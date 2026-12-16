package io.micronaut.security.oauth2.endpoint.authorization.pkce;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CodeChallengeVerifierTest {

    /**
     * Example from <a href="https://www.rfc-editor.org/rfc/rfc7636#appendix-B">RFC 7636 Appendix B</a>.
     */
    private static final String RFC_CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String RFC_S256_CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Test
    void s256MethodDerivesTheRfc7636Example() {
        S256CodeChallengeMethod method = new S256CodeChallengeMethod();

        assertEquals("S256", method.getName());
        assertEquals(RFC_S256_CODE_CHALLENGE, method.codeChallenge(RFC_CODE_VERIFIER));
    }

    @Test
    void plainMethodReturnsTheCodeVerifier() {
        PlainCodeChallengeMethod method = new PlainCodeChallengeMethod();

        assertEquals("plain", method.getName());
        assertEquals(RFC_CODE_VERIFIER, method.codeChallenge(RFC_CODE_VERIFIER));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX",  // 42 characters
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEj+k", // '+' is not allowed
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEj k", // ' ' is not allowed
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjñk", // non-ASCII
    })
    void malformedVerifiersAreRejected(String codeVerifier) {
        assertFalse(CodeChallengeVerifier.isWellFormed(codeVerifier));
    }

    @Test
    void verifierLengthBoundaries() {
        assertTrue(CodeChallengeVerifier.isWellFormed("a".repeat(43)));
        assertTrue(CodeChallengeVerifier.isWellFormed("a".repeat(128)));
        assertFalse(CodeChallengeVerifier.isWellFormed("a".repeat(129)));
        assertTrue(CodeChallengeVerifier.isWellFormed("AZaz09-._~" + "a".repeat(33)));
    }

    @Test
    void s256CodeChallengeIs43Base64UrlCharacters() {
        assertTrue(CodeChallengeVerifier.isWellFormedCodeChallenge(RFC_S256_CODE_CHALLENGE, "S256"));
        assertTrue(CodeChallengeVerifier.isWellFormedCodeChallenge("AZaz09-_" + "a".repeat(35), "S256"));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c",   // 42 characters
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cMa", // 44 characters
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c.",  // '.' is not base64url
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c~",  // '~' is not base64url
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c=",  // padding is not allowed
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM",  // '+' is not base64url
    })
    void malformedS256CodeChallengesAreRejected(String codeChallenge) {
        assertFalse(CodeChallengeVerifier.isWellFormedCodeChallenge(codeChallenge, "S256"));
    }

    @Test
    void codeChallengeOfAnotherMethodHasTheFormOfACodeVerifier() {
        assertTrue(CodeChallengeVerifier.isWellFormedCodeChallenge("AZaz09-._~" + "a".repeat(33), "plain"));
        assertTrue(CodeChallengeVerifier.isWellFormedCodeChallenge("a".repeat(128), "plain"));
        assertTrue(CodeChallengeVerifier.isWellFormedCodeChallenge("a".repeat(43), null));
        assertFalse(CodeChallengeVerifier.isWellFormedCodeChallenge("a".repeat(42), "plain"));
        assertFalse(CodeChallengeVerifier.isWellFormedCodeChallenge("a".repeat(129), "plain"));
        assertFalse(CodeChallengeVerifier.isWellFormedCodeChallenge(null, "plain"));
    }
}
