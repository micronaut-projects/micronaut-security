package example.micronaut.authorization;

import java.util.List;

/**
 * A row of the page which lists what the user granted.
 *
 * @param id The primary key of the consent
 * @param applicationName The name of the application
 * @param scopes The scopes granted
 */
public record GrantedConsent(Long id, String applicationName, List<String> scopes) {
}
