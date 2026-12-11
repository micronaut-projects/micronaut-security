package example.micronaut.token;

import io.micronaut.data.annotation.Query;
import io.micronaut.data.jdbc.annotation.JdbcRepository;
import io.micronaut.data.model.query.builder.sql.Dialect;
import io.micronaut.data.repository.CrudRepository;

@JdbcRepository(dialect = Dialect.H2)
public interface RefreshTokenRepository extends CrudRepository<RefreshTokenEntity, String> {

    /**
     * @param tokenHash SHA-256 digest of the refresh token
     * @return 1 if the token was valid and this call revoked it, 0 if it does not exist or was already revoked
     */
    @Query("UPDATE refresh_token SET revoked = TRUE WHERE token_hash = :tokenHash AND revoked = FALSE")
    long revoke(String tokenHash);

    /**
     * Revokes the refresh tokens a user's authorization gave an application.
     *
     * @param username The user
     * @param clientId The client identifier of the application
     * @return The number of tokens revoked
     */
    @Query("UPDATE refresh_token SET revoked = TRUE WHERE username = :username AND client_id = :clientId AND revoked = FALSE")
    long revokeByUsernameAndClientId(String username, String clientId);
}
