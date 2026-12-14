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
package io.micronaut.security.oauth2.endpoint.authorization.pkce;

import io.micronaut.core.annotation.Experimental;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Authorization server side of Proof Key for Code Exchange (PKCE). It is the single place that decides which code
 * challenge methods the authorization server accepts and whether a {@code code_verifier} sent to the token endpoint
 * matches the {@code code_challenge} of the authorization request.
 *
 * <p>The authorization server metadata publishes {@link #getCodeChallengeMethodsSupported()}, the authorization
 * endpoint uses {@link #isSupported(String)} and the token endpoint uses {@link #verify(String, String, String)}, so
 * the methods published and the methods enforced are always the same. How a method derives a code challenge is
 * contributed with {@link CodeChallengeMethod} beans.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-4.6">RFC 7636 Section 4.6: Server Verifies code_verifier before Returning the Tokens</a>
 */
@Experimental
public interface CodeChallengeVerifier {

    /**
     * Minimum length of a code verifier.
     */
    int CODE_VERIFIER_MIN_LENGTH = 43;

    /**
     * Maximum length of a code verifier.
     */
    int CODE_VERIFIER_MAX_LENGTH = 128;

    /**
     * @return The code challenge methods the authorization server accepts, in the configured order. An empty list means the authorization server does not support PKCE.
     */
    @NonNull
    List<String> getCodeChallengeMethodsSupported();

    /**
     * Whether the authorization server accepts a code challenge method. Method names are case-sensitive.
     *
     * @param codeChallengeMethod The code challenge method, for example {@code S256}.
     * @return {@code true} if the authorization server accepts the method
     */
    boolean isSupported(@Nullable String codeChallengeMethod);

    /**
     * Verifies the code verifier of a token request against the code challenge of the authorization request.
     *
     * <p>Pass the code challenge and the code challenge method <strong>stored with the authorization code</strong>,
     * never values read from the token request. The token endpoint must reject the request if this method returns
     * {@code false}. It returns:</p>
     * <ul>
     * <li>{@code true} if there is neither a code challenge nor a code verifier: the authorization request did not
     * use PKCE, which the authorization endpoint only allows when PKCE is not required.</li>
     * <li>{@code false} if there is a code verifier but no code challenge, which prevents a PKCE downgrade.</li>
     * <li>{@code false} if there is a code challenge but no code verifier.</li>
     * <li>{@code false} if the authorization server does not accept the code challenge method, for example because
     * the configuration changed after the authorization code was issued.</li>
     * <li>{@code false} if the code verifier is not well-formed or it does not match the code challenge.</li>
     * </ul>
     *
     * @param codeVerifier The {@code code_verifier} parameter of the token request, or {@code null} if the request has none.
     * @param codeChallenge The {@code code_challenge} stored with the authorization code, or {@code null} if the authorization request had none.
     * @param codeChallengeMethod The {@code code_challenge_method} stored with the authorization code, or {@code null} if the authorization request had no code challenge.
     * @return {@code true} if the token request passes the PKCE verification
     * @see <a href="https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1">RFC 9700 Section 2.1.1: Authorization Code Grant</a>
     */
    boolean verify(@Nullable String codeVerifier, @Nullable String codeChallenge, @Nullable String codeChallengeMethod);

    /**
     * Whether a code verifier has the form RFC 7636 requires: 43 to 128 characters from
     * {@code [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"}. To check a code challenge use
     * {@link #isWellFormedCodeChallenge(String, String)}.
     *
     * @param codeVerifier The code verifier
     * @return {@code true} if the code verifier is well-formed
     * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-4.1">RFC 7636 Section 4.1: Client Creates a Code Verifier</a>
     */
    static boolean isWellFormed(@Nullable String codeVerifier) {
        if (codeVerifier == null
            || codeVerifier.length() < CODE_VERIFIER_MIN_LENGTH
            || codeVerifier.length() > CODE_VERIFIER_MAX_LENGTH) {
            return false;
        }
        for (int i = 0; i < codeVerifier.length(); i++) {
            char c = codeVerifier.charAt(i);
            if (!isBase64Url(c) && c != '.' && c != '~') {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether a code challenge has the form its code challenge method produces. A {@code S256} code challenge is the
     * unpadded base64url encoding of a SHA-256 digest: exactly 43 characters from
     * {@code [A-Z] / [a-z] / [0-9] / "-" / "_"}. A code challenge of any other method has the form of a code verifier.
     *
     * @param codeChallenge The code challenge
     * @param codeChallengeMethod The code challenge method
     * @return {@code true} if the code challenge is well-formed
     * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-4.2">RFC 7636 Section 4.2: Client Creates the Code Challenge</a>
     */
    static boolean isWellFormedCodeChallenge(@Nullable String codeChallenge, @Nullable String codeChallengeMethod) {
        if (!S256PkceGenerator.CODE_CHALLENGE_METHOD_S256.equals(codeChallengeMethod)) {
            return isWellFormed(codeChallenge);
        }
        if (codeChallenge == null || codeChallenge.length() != CODE_VERIFIER_MIN_LENGTH) {
            return false;
        }
        for (int i = 0; i < codeChallenge.length(); i++) {
            if (!isBase64Url(codeChallenge.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isBase64Url(char c) {
        return (c >= 'A' && c <= 'Z')
            || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9')
            || c == '-' || c == '_';
    }
}
