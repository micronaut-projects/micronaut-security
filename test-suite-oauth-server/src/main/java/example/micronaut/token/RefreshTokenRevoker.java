package example.micronaut.token;

import jakarta.inject.Singleton;

/**
 * Revokes refresh tokens when a user withdraws the authorization of an application.
 */
@Singleton
public class RefreshTokenRevoker {

    private final RefreshTokenRepository repository;

    RefreshTokenRevoker(RefreshTokenRepository repository) {
        this.repository = repository;
    }

    /**
     * @param username The user
     * @param clientId The client identifier of the application
     */
    public void revoke(String username, String clientId) {
        repository.revokeByUsernameAndClientId(username, clientId);
    }
}
