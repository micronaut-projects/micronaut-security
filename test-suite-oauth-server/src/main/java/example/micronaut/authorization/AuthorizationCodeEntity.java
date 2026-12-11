package example.micronaut.authorization;

import io.micronaut.data.annotation.Id;
import io.micronaut.data.annotation.MappedEntity;
import org.jspecify.annotations.Nullable;

import java.time.Instant;

/**
 * An authorization code issued by the authorization endpoint and not yet redeemed.
 *
 * @param codeHash SHA-256 digest of the authorization code. The code itself is not saved.
 * @param clientId The client identifier of the application the code was issued to
 * @param redirectUri The {@code redirect_uri} parameter of the authorization request, if it had one
 * @param scopes The scopes granted, space-delimited
 * @param codeChallenge The PKCE code challenge
 * @param codeChallengeMethod The PKCE code challenge method
 * @param resources The resource indicators of the authorization request, one per line
 * @param username The user who granted the authorization
 * @param roles The roles of the user, space-delimited
 * @param expiresAt The instant at which the code expires
 */
@MappedEntity("authorization_code")
public record AuthorizationCodeEntity(
    @Id String codeHash,
    String clientId,
    @Nullable String redirectUri,
    String scopes,
    @Nullable String codeChallenge,
    @Nullable String codeChallengeMethod,
    String resources,
    String username,
    String roles,
    Instant expiresAt
) {
}
