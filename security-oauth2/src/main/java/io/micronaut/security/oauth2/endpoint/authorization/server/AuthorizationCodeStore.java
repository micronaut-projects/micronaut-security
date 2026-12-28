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
package io.micronaut.security.oauth2.endpoint.authorization.server;

import io.micronaut.core.annotation.Experimental;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Keeps the authorization codes the authorization endpoint issues until the token endpoint redeems them.
 * There is no default implementation: an application that enables the authorization endpoint provides a bean of this
 * type. With more than one instance of the application the store must be shared, for example a database.
 *
 * <p>An authorization code is a credential. Implementations should store a hash of the code, not the code, and must
 * not log it.</p>
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2">RFC 6749 Section 4.1.2: Authorization Response</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-10.5">RFC 6749 Section 10.5: Authorization Codes</a>
 * @since 5.6.0
 */
@Experimental
public interface AuthorizationCodeStore {

    /**
     * Saves an authorization code that was just issued.
     *
     * @param code The authorization code
     * @param details What the token endpoint needs to redeem the code
     */
    void save(@NonNull String code, @NonNull AuthorizationCodeDetails details);

    /**
     * Redeems an authorization code. A code is single use: this method removes it, atomically, so that a second call
     * with the same code returns {@code null}.
     *
     * @param code The authorization code
     * @return The details saved with the code, or {@code null} if the code is unknown, was already redeemed or has expired.
     */
    @Nullable
    AuthorizationCodeDetails consume(@NonNull String code);
}
