package example.micronaut.authorization;

import io.micronaut.data.annotation.GeneratedValue;
import io.micronaut.data.annotation.Id;
import io.micronaut.data.annotation.MappedEntity;
import org.jspecify.annotations.Nullable;

/**
 * The scopes a user granted to an application.
 *
 * @param id Primary key
 * @param username The user who granted the scopes
 * @param clientId The client identifier of the application
 * @param scopes The scopes granted, space-delimited
 */
@MappedEntity("oauth_consent")
public record ConsentEntity(
    @Id @GeneratedValue @Nullable Long id,
    String username,
    String clientId,
    String scopes
) {
}
