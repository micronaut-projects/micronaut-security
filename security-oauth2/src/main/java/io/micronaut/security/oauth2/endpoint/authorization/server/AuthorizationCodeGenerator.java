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

/**
 * Generates the authorization codes the authorization endpoint issues.
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-10.10">RFC 6749 Section 10.10: Credentials-Guessing Attacks</a>
 * @since 5.6.0
 */
@Experimental
@FunctionalInterface
public interface AuthorizationCodeGenerator {

    /**
     * Generates an authorization code. It must not be guessable and must only use characters that are safe in a URI
     * query component.
     *
     * @return a new authorization code
     */
    @NonNull
    String generate();
}
