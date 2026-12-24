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

/**
 * A Proof Key for Code Exchange (PKCE) code challenge method: how a code challenge is derived from a code verifier.
 * There is one bean per method. {@link #getName()} returns the method name, for example {@code S256}, and the bean
 * must be qualified with the same name: {@code @Named("S256")}. Two beans must not share a name: to change a
 * built-in method, replace its bean with {@link io.micronaut.context.annotation.Replaces}.
 *
 * <p>An implementation only transforms a code verifier. {@link CodeChallengeVerifier} checks that the code verifier
 * is well-formed and compares the result with the code challenge in constant time. A bean existing does not mean
 * the authorization server accepts its method: {@link CodeChallengeVerifier#isSupported(String)} tells.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-4.2">RFC 7636 Section 4.2: Client Creates the Code Challenge</a>
 */
@Experimental
public interface CodeChallengeMethod extends Named {

    /**
     * Derives the code challenge of a code verifier.
     *
     * @param codeVerifier A well-formed code verifier
     * @return The code challenge of the code verifier
     */
    @NonNull
    String codeChallenge(@NonNull String codeVerifier);
}
