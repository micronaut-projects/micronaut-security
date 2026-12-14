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

import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;

/**
 * {@link CodeChallengeMethod} for the {@code plain} code challenge method: {@code code_challenge == code_verifier}.
 * The {@code plain} method gives no protection against a code challenge seen in transit, so the authorization server
 * only accepts it when {@code plain} is listed in
 * {@link io.micronaut.security.oauth2.metadata.OauthAuthorizationServerControllerConfiguration#getCodeChallengeMethodsSupported()}.
 * Use {@code S256} whenever clients support it.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-4.2">RFC 7636 Section 4.2</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7636#section-7.2">RFC 7636 Section 7.2: Protection against Eavesdroppers</a>
 */
@Named(PlainPkceGenerator.CODE_CHALLENGE_METHOD_PLAIN)
@Singleton
public class PlainCodeChallengeMethod implements CodeChallengeMethod {

    @Override
    @NonNull
    public String codeChallenge(@NonNull String codeVerifier) {
        return codeVerifier;
    }

    @Override
    @NonNull
    public String getName() {
        return PlainPkceGenerator.CODE_CHALLENGE_METHOD_PLAIN;
    }
}
