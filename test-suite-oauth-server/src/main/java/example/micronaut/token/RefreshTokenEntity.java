package example.micronaut.token;

import io.micronaut.data.annotation.Id;
import io.micronaut.data.annotation.MappedEntity;

import java.time.Instant;

/**
 * A refresh token issued to an application.
 *
 * @param tokenHash SHA-256 digest of the refresh token. The token itself is not saved.
 * @param username The user who granted the authorization
 * @param roles The roles of the user, space-delimited
 * @param clientId The client identifier of the application the token was issued to
 * @param scopes The scopes granted, space-delimited
 * @param revoked Whether the token can no longer be used
 * @param createdAt The instant at which the token was issued
 */
@MappedEntity("refresh_token")
public record RefreshTokenEntity(
    @Id String tokenHash,
    String username,
    String roles,
    String clientId,
    String scopes,
    boolean revoked,
    Instant createdAt
) {
}
