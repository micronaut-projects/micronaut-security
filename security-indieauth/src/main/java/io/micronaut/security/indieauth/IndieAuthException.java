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
package io.micronaut.security.indieauth;

/**
 * A step of the IndieAuth flow failed. The message names the step and never contains URLs or values sent by the
 * user or a server, so it can be logged.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
final class IndieAuthException extends RuntimeException {

    /**
     * @param message The reason
     */
    IndieAuthException(String message) {
        super(message, null, false, false);
    }
}
