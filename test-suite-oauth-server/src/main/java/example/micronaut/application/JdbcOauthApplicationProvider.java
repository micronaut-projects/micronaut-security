package example.micronaut.application;

import io.micronaut.security.oauth2.client.OauthApplication;
import io.micronaut.security.oauth2.client.OauthApplicationProvider;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Lets the authorization endpoint of Micronaut Security find the applications registered in the database.
 */
@Singleton
class JdbcOauthApplicationProvider implements OauthApplicationProvider {

    private final OauthApplicationRepository repository;

    JdbcOauthApplicationProvider(OauthApplicationRepository repository) {
        this.repository = repository;
    }

    @Override
    public @Nullable OauthApplication findByClientId(@NonNull String clientId) {
        return repository.findById(clientId).map(OauthApplicationEntity::toOauthApplication).orElse(null);
    }
}
