package example.micronaut.user;

import io.micronaut.data.annotation.Id;
import io.micronaut.data.annotation.MappedEntity;

/**
 * A resource owner: a user who can log in and grant applications access.
 *
 * @param username The username
 * @param passwordHash The password, encoded with a {@link io.micronaut.security.password.PasswordEncoder}
 */
@MappedEntity("app_user")
public record UserEntity(@Id String username, String passwordHash) {
}
