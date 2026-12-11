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

import io.micronaut.context.annotation.Secondary;
import io.micronaut.core.annotation.Internal;
import jakarta.inject.Singleton;

import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Default implementation of {@link AuthorizationCodeGenerator}. It generates a 256-bit value with a cryptographically
 * secure random number generator and returns its hexadecimal representation, a 64 character string.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
@Secondary
@Singleton
final class DefaultAuthorizationCodeGenerator implements AuthorizationCodeGenerator {

    private static final int CODE_BYTES = 32;

    private static final HexFormat HEX_FORMAT = HexFormat.of();

    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    public String generate() {
        byte[] code = new byte[CODE_BYTES];
        secureRandom.nextBytes(code);
        return HEX_FORMAT.formatHex(code);
    }
}
