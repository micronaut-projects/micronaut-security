package example.micronaut.token;

import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.token.generator.RefreshTokenGenerator;
import io.micronaut.security.token.validator.RefreshTokenValidator;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Optional;

/**
 * Generates opaque refresh tokens: a 256-bit random value. The refresh token is looked up in the database when it is
 * used, so it does not need to be signed.
 *
 * <p>Micronaut Security only issues refresh tokens if there is a {@link RefreshTokenValidator}, so this class is
 * one too. There is no signature to check: a token is valid if it is in the database.</p>
 */
@Singleton
class RandomRefreshTokenGenerator implements RefreshTokenGenerator, RefreshTokenValidator {

    private static final int TOKEN_BYTES = 32;

    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    public @NonNull String createKey(@NonNull Authentication authentication) {
        byte[] token = new byte[TOKEN_BYTES];
        secureRandom.nextBytes(token);
        return HexFormat.of().formatHex(token);
    }

    @Override
    public @NonNull Optional<String> generate(@NonNull Authentication authentication, @NonNull String token) {
        return Optional.of(token);
    }

    @Override
    public @NonNull Optional<String> validate(@NonNull String refreshToken) {
        return Optional.of(refreshToken);
    }
}
