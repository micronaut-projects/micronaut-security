package example.micronaut.application;

import org.jspecify.annotations.Nullable;

/**
 * The outcome of registering an application.
 *
 * @param application The application saved
 * @param clientSecret The client secret issued, {@code null} for a public client. This is the only time it is available: only its hash is saved.
 */
public record RegisteredApplication(OauthApplicationEntity application, @Nullable String clientSecret) {
}
