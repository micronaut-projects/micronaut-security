package example.micronaut.authorization;

import example.micronaut.Hashes;
import example.micronaut.Scopes;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeDetails;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeStore;
import io.micronaut.transaction.annotation.Transactional;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.util.Optional;

/**
 * Keeps the authorization codes in the database until the token endpoint redeems them. Only the hash of a code is
 * saved, so a copy of the database does not let anyone redeem the codes in it.
 */
@Singleton
public class JdbcAuthorizationCodeStore implements AuthorizationCodeStore {

    private final AuthorizationCodeRepository repository;

    JdbcAuthorizationCodeStore(AuthorizationCodeRepository repository) {
        this.repository = repository;
    }

    @Override
    public void save(@NonNull String code, @NonNull AuthorizationCodeDetails details) {
        repository.save(new AuthorizationCodeEntity(Hashes.sha256(code),
            details.clientId(),
            details.redirectUri(),
            Scopes.join(details.scopes()),
            details.codeChallenge(),
            details.codeChallengeMethod(),
            String.join("\n", details.resources()),
            details.authentication().getName(),
            Scopes.join(details.authentication().getRoles()),
            details.expiresAt()));
    }

    /**
     * A code is redeemed once. The row is deleted in the transaction which reads it, and the code is only returned
     * if this call is the one which deleted it.
     */
    @Override
    @Transactional
    public @Nullable AuthorizationCodeDetails consume(@NonNull String code) {
        String codeHash = Hashes.sha256(code);
        Optional<AuthorizationCodeEntity> found = repository.findById(codeHash);
        if (found.isEmpty() || repository.deleteByCodeHash(codeHash) != 1) {
            return null;
        }
        AuthorizationCodeEntity entity = found.get();
        AuthorizationCodeDetails details = new AuthorizationCodeDetails(entity.clientId(),
            entity.redirectUri(),
            Scopes.split(entity.scopes()),
            entity.codeChallenge(),
            entity.codeChallengeMethod(),
            entity.resources().lines().filter(line -> !line.isBlank()).toList(),
            Authentication.build(entity.username(), Scopes.split(entity.roles())),
            entity.expiresAt());
        return details.isExpired(Instant.now()) ? null : details;
    }
}
