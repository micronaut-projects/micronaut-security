package io.micronaut.security.oauth2.endpoint.authorization.pkce;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CodeChallengeVerifierTest {

    /**
     * Example from <a href="https://www.rfc-editor.org/rfc/rfc7636#appendix-B">RFC 7636 Appendix B</a>.
     */
    private static final String RFC_CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String RFC_S256_CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private final S256CodeChallengeVerifier s256 = new S256CodeChallengeVerifier();
    private final PlainCodeChallengeVerifier plain = new PlainCodeChallengeVerifier();

    @Test
    void s256AcceptsTheRfc7636Example() {
        assertTrue(s256.verify(RFC_CODE_VERIFIER, RFC_S256_CODE_CHALLENGE));
    }

    @Test
    void s256AcceptsVerifiersFromTheS256Generator() {
        Pkce pkce = new S256PkceGenerator(new DefaultCodeVerifierGenerator(new PkceConfigurationProperties())).generate();
        assertTrue(s256.verify(pkce.getCodeVerifier(), pkce.getCodeChallenge()));
    }

    @Test
    void s256RejectsAVerifierThatDoesNotMatch() {
        assertFalse(s256.verify(RFC_CODE_VERIFIER.replace('d', 'e'), RFC_S256_CODE_CHALLENGE));
    }

    @Test
    void s256RejectsTheVerifierSentAsTheChallenge() {
        // A downgrade to plain: the challenge is the verifier itself.
        assertFalse(s256.verify(RFC_CODE_VERIFIER, RFC_CODE_VERIFIER));
    }

    @Test
    void plainAcceptsAnEqualVerifier() {
        assertTrue(plain.verify(RFC_CODE_VERIFIER, RFC_CODE_VERIFIER));
    }

    @Test
    void plainRejectsAVerifierThatDoesNotMatch() {
        assertFalse(plain.verify(RFC_CODE_VERIFIER, RFC_CODE_VERIFIER.replace('d', 'e')));
        assertFalse(plain.verify(RFC_CODE_VERIFIER, RFC_S256_CODE_CHALLENGE));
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
        assertFalse(plain.verify(codeVerifier, codeVerifier == null ? "" : codeVerifier));
        String challenge = codeVerifier == null ? "" : S256PkceGenerator.hash(codeVerifier);
        assertFalse(s256.verify(codeVerifier, challenge));
    }

    @Test
    void verifierLengthBoundaries() {
        assertTrue(CodeChallengeVerifier.isWellFormed("a".repeat(43)));
        assertTrue(CodeChallengeVerifier.isWellFormed("a".repeat(128)));
        assertFalse(CodeChallengeVerifier.isWellFormed("a".repeat(129)));
        assertTrue(CodeChallengeVerifier.isWellFormed("AZaz09-._~" + "a".repeat(33)));
    }

    @Test
    void tooLongVerifierIsRejectedEvenWhenItMatches() {
        String codeVerifier = "a".repeat(129);
        assertFalse(s256.verify(codeVerifier, S256PkceGenerator.hash(codeVerifier)));
        assertFalse(plain.verify(codeVerifier, codeVerifier));
    }
}
