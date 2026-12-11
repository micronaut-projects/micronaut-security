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
package io.micronaut.security.oauth2.client.id;

/**
 * Generates OAuth 2.0 client identifiers.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6749#section-2.2">RFC 6749 - Client Identifier</a>
 * @author Sergio del Amo
 * @since 5.6.0
 */
public interface ClientIdGenerator {

    /**
     * Generates a client identifier.
     *
     * @return a new OAuth 2.0 client identifier
     */
    String generate();
}
