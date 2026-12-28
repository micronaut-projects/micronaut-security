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

import io.micronaut.context.annotation.Secondary;
import io.micronaut.core.annotation.Internal;
import jakarta.inject.Singleton;

import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Default implementation of {@link ClientSecretGenerator}.
 *
 * <p>It follows the OAuth 2.0 recommendation of generating a 256-bit value with a cryptographically secure random number generator
 * and converting it to its hexadecimal representation. The generated secret is a 64 character lowercase hexadecimal string.
 * It does not rely on UUIDs, which may be derived from a timestamp or the MAC address of the server.</p>
 *
 * @see <a href="https://www.oauth.com/oauth2-servers/client-registration/client-id-secret/">OAuth 2.0 Servers - Client ID and Secret</a>
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
@Secondary
@Singleton
final class DefaultClientSecretGenerator implements ClientSecretGenerator {

    /**
     * Number of random bytes of a client secret: 256 bits.
     */
    static final int SECRET_BYTES = 32;

    private static final HexFormat HEX_FORMAT = HexFormat.of();

    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    public String generate() {
        byte[] secret = new byte[SECRET_BYTES];
        secureRandom.nextBytes(secret);
        return HEX_FORMAT.formatHex(secret);
    }
}
