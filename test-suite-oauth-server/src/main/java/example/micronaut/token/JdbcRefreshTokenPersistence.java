package example.micronaut.token;

import example.micronaut.Hashes;
import example.micronaut.Scopes;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.token.event.RefreshTokenGeneratedEvent;
import io.micronaut.security.token.refresh.RefreshTokenPersistence;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/**
 * Saves the hash of every refresh token Micronaut Security generates, with the user, the application and the scopes
 * it was issued for.
 */
@Singleton
class JdbcRefreshTokenPersistence implements RefreshTokenPersistence {

    private final RefreshTokenRepository repository;

    JdbcRefreshTokenPersistence(RefreshTokenRepository repository) {
        this.repository = repository;
    }

    @Override
    public void persistToken(RefreshTokenGeneratedEvent event) {
        Authentication authentication = event.getAuthentication();
        Map<String, Object> attributes = authentication.getAttributes();
        repository.save(new RefreshTokenEntity(Hashes.sha256(event.getRefreshToken()),
            authentication.getName(),
            Scopes.join(authentication.getRoles()),
            Objects.toString(attributes.get(TokenIssuer.CLIENT_ID), ""),
            Objects.toString(attributes.get(TokenIssuer.SCOPE), ""),
            false,
            Instant.now()));
    }

    @Override
    public Publisher<Authentication> getAuthentication(String refreshToken) {
        return Mono.fromCallable(() -> repository.findById(Hashes.sha256(refreshToken))
                .filter(token -> !token.revoked())
                .map(token -> Authentication.build(token.username(), Scopes.split(token.roles())))
                .orElse(null));
    }
}
