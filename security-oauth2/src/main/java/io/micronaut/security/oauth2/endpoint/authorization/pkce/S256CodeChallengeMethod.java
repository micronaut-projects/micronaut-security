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

import io.micronaut.context.annotation.Requires;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;

/**
 * {@link CodeChallengeMethod} for the {@code S256} code challenge method:
 * {@code code_challenge == BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))}.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-4.2">RFC 7636 Section 4.2</a>
 */
@Named(S256PkceGenerator.CODE_CHALLENGE_METHOD_S256)
@Singleton
@Requires(condition = Sha256Condition.class)
public class S256CodeChallengeMethod implements CodeChallengeMethod {

    @Override
    @NonNull
    public String codeChallenge(@NonNull String codeVerifier) {
        return S256PkceGenerator.hash(codeVerifier);
    }

    @Override
    @NonNull
    public String getName() {
        return S256PkceGenerator.CODE_CHALLENGE_METHOD_S256;
    }
}
