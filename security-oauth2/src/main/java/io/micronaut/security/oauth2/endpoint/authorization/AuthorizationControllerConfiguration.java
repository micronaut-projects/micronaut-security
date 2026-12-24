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
package io.micronaut.security.oauth2.endpoint.authorization;

import io.micronaut.security.endpoints.ControllerConfiguration;
import org.jspecify.annotations.NonNull;

import java.time.Duration;

/**
 * Encapsulates the configuration of {@link AuthorizationController}.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
public interface AuthorizationControllerConfiguration extends ControllerConfiguration {

    /**
     * @return How long an authorization code can be redeemed after it is issued.
     * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2">RFC 6749 Section 4.1.2: Authorization Response</a>
     */
    @NonNull
    Duration getCodeExpiration();

    /**
     * @return Whether an authorization request must include a PKCE code challenge. If it is required, the authorization server must support at least one code challenge method.
     * @see <a href="https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1">RFC 9700 Section 2.1.1: Authorization Code Grant</a>
     */
    boolean isPkceRequired();
}
