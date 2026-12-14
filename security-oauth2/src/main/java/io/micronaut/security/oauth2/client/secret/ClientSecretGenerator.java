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
package io.micronaut.security.oauth2.client.secret;

/**
 * Generates OAuth 2.0 client secrets.
 *
 * <p>Implementations must generate secrets with a cryptographically secure random number generator and at least
 * 256 bits of entropy. Client secrets are typically stored as a fast, unsalted hash such as SHA-256, which is only
 * safe if the secret cannot be guessed. Do not return UUIDs, timestamps, or other low-entropy or predictable values.</p>
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6749#section-2.3.1">RFC 6749 - Client Password</a>
 * @author Sergio del Amo
 * @since 5.6.0
 */
public interface ClientSecretGenerator {

    /**
     * Generates a client secret.
     *
     * @return a new OAuth 2.0 client secret
     */
    String generate();
}
