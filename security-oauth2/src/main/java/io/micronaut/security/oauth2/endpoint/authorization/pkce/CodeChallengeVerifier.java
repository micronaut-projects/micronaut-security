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
import io.micronaut.core.naming.Named;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Authorization server side of Proof Key for Code Exchange (PKCE). Verifies the {@code code_verifier} a client sends
 * to the token endpoint against the {@code code_challenge} it sent with the authorization request.
 * There is one bean per code challenge method, and {@link #getName()} returns that method, for example {@code S256}.
 * A bean existing does not mean the authorization server accepts its method: look verifiers up through
 * {@link CodeChallengeVerifierResolver}, which only returns those for the configured methods.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-4.6">RFC 7636 Section 4.6: Server Verifies code_verifier before Returning the Tokens</a>
 */
@Experimental
public interface CodeChallengeVerifier extends Named {

    /**
     * Minimum length of a code verifier.
     */
    int CODE_VERIFIER_MIN_LENGTH = 43;

    /**
     * Maximum length of a code verifier.
     */
    int CODE_VERIFIER_MAX_LENGTH = 128;

    /**
     * Verifies a code verifier against a code challenge.
     *
     * @param codeVerifier The {@code code_verifier} parameter of the token request, or {@code null} if the request has none.
     * @param codeChallenge The {@code code_challenge} the client sent with the authorization request.
     * @return {@code true} if the code verifier is well-formed and matches the code challenge, {@code false} otherwise.
     */
    boolean verify(@Nullable String codeVerifier, @NonNull String codeChallenge);

    /**
     * Whether a code verifier has the form RFC 7636 requires: 43 to 128 characters from
     * {@code [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"}.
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
            boolean unreserved = (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '-' || c == '.' || c == '_' || c == '~';
            if (!unreserved) {
                return false;
            }
        }
        return true;
    }
}
