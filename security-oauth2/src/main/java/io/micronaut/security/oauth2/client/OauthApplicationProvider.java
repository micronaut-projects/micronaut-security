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
package io.micronaut.security.oauth2.client;

import io.micronaut.core.annotation.Experimental;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Looks up the applications, the OAuth 2.0 clients, registered with the authorization server.
 * There is no default implementation: an application that enables the authorization endpoint provides a bean of this
 * type, typically backed by a database.
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-2">RFC 6749 Section 2: Client Registration</a>
 * @since 5.6.0
 */
@Experimental
@FunctionalInterface
public interface OauthApplicationProvider {

    /**
     * Finds a registered application by its client identifier.
     *
     * @param clientId The client identifier
     * @return The application, or {@code null} if no application is registered with that client identifier.
     */
    @Nullable
    OauthApplication findByClientId(@NonNull String clientId);
}
