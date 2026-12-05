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
 * The single place that decides which PKCE code challenge methods the authorization server accepts. The authorization
 * server metadata publishes {@link #getCodeChallengeMethodsSupported()}, and the authorization and token endpoints use
 * {@link #find(String)}, so the methods published and the methods enforced are always the same.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Experimental
public interface CodeChallengeVerifierResolver {

    /**
     * @return The code challenge methods the authorization server accepts, in the configured order. An empty list means the authorization server does not support PKCE.
     */
    @NonNull
    List<String> getCodeChallengeMethodsSupported();

    /**
     * Finds the verifier for a code challenge method. Method names are case-sensitive.
     *
     * @param codeChallengeMethod The code challenge method, for example {@code S256}.
     * @return The verifier, or {@code null} if the authorization server does not accept the method.
     */
    @Nullable
    CodeChallengeVerifier find(@Nullable String codeChallengeMethod);
}
