package example.micronaut.application;

import io.micronaut.security.oauth2.client.id.ClientIdGenerator;
import jakarta.inject.Singleton;

import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Micronaut Security does not ship a {@link ClientIdGenerator}. This one generates a 128-bit random value. A client
 * identifier is not a secret, but it should not be guessable.
 */
@Singleton
class RandomClientIdGenerator implements ClientIdGenerator {

    private static final int CLIENT_ID_BYTES = 16;

    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    public String generate() {
        byte[] clientId = new byte[CLIENT_ID_BYTES];
        secureRandom.nextBytes(clientId);
        return HexFormat.of().formatHex(clientId);
    }
}
