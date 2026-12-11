package example.micronaut.token;

import example.micronaut.Hashes;
import example.micronaut.application.OauthApplicationEntity;
import example.micronaut.application.OauthApplicationRepository;
import io.micronaut.security.oauth2.client.ClientPassword;
import io.micronaut.security.oauth2.endpoint.token.TokenErrorResponseException;
import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.security.oauth2.endpoint.token.response.TokenError;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

/**
 * Authenticates the client which calls the token endpoint, as described in RFC 6749 Section 2.3.
 *
 * <p>A confidential client sends its client secret, with HTTP Basic authentication or in the request body. A public
 * client has no secret: it identifies itself with the {@code client_id} parameter and relies on PKCE.</p>
 */
@Singleton
class ClientAuthenticator {

    private final OauthApplicationRepository repository;

    ClientAuthenticator(OauthApplicationRepository repository) {
        this.repository = repository;
    }

    /**
     * @param accessTokenRequest The token request
     * @param clientPassword The client credentials the token endpoint found in the request, if any
     * @return The application which makes the request
     * @throws TokenErrorResponseException with {@code invalid_client} if the client cannot be authenticated
     */
    OauthApplicationEntity authenticate(AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword) {
        String clientId = clientPassword != null ? clientPassword.clientId() : accessTokenRequest.getClientId();
        if (clientId == null || clientId.isBlank()) {
            throw invalidClient();
        }
        OauthApplicationEntity application = repository.findById(clientId).orElseThrow(ClientAuthenticator::invalidClient);
        if (application.publicClient()) {
            return application;
        }
        if (clientPassword == null || !Hashes.matches(clientPassword.clientSecret(), application.clientSecretHash())) {
            throw invalidClient();
        }
        return application;
    }

    private static TokenErrorResponseException invalidClient() {
        return new TokenErrorResponseException(TokenError.INVALID_CLIENT, "Client authentication failed");
    }
}
