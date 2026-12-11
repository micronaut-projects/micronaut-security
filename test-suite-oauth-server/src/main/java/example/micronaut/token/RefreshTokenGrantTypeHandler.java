package example.micronaut.token;

import example.micronaut.Hashes;
import example.micronaut.Scopes;
import example.micronaut.application.OauthApplicationEntity;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.security.oauth2.client.ClientPassword;
import io.micronaut.security.oauth2.endpoint.token.TokenErrorResponseException;
import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.security.oauth2.endpoint.token.response.TokenError;
import io.micronaut.security.oauth2.grants.ReactiveGrantTypeHandler;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.concurrent.ExecutorService;

/**
 * Exchanges a refresh token for new tokens: the {@code refresh_token} grant of RFC 6749 Section 6.
 *
 * <p>The handler of Micronaut Security for this grant is tied to the cookie based authentication and to refresh
 * tokens which are not bound to a client, so it is not loaded in this application. This one authenticates the client,
 * checks that the refresh token was issued to it, and rotates the refresh token: the one used is revoked.</p>
 */
@Named(RefreshTokenGrantTypeHandler.GRANT_TYPE)
@Singleton
class RefreshTokenGrantTypeHandler implements ReactiveGrantTypeHandler {

    static final String GRANT_TYPE = "refresh_token";

    private final ClientAuthenticator clientAuthenticator;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TokenIssuer tokenIssuer;
    private final ExecutorService blockingExecutor;

    RefreshTokenGrantTypeHandler(ClientAuthenticator clientAuthenticator,
                                 RefreshTokenRepository refreshTokenRepository,
                                 TokenIssuer tokenIssuer,
                                 @Named(TaskExecutors.BLOCKING) ExecutorService blockingExecutor) {
        this.clientAuthenticator = clientAuthenticator;
        this.refreshTokenRepository = refreshTokenRepository;
        this.tokenIssuer = tokenIssuer;
        this.blockingExecutor = blockingExecutor;
    }

    @Override
    public String getName() {
        return GRANT_TYPE;
    }

    @Override
    @SingleResult
    public Publisher<HttpResponse<?>> handle(HttpRequest<?> request,
                                             AccessTokenRequest accessTokenRequest,
                                             @Nullable ClientPassword clientPassword) {
        return Mono.<HttpResponse<?>>fromCallable(() -> refresh(accessTokenRequest, clientPassword))
            .subscribeOn(Schedulers.fromExecutorService(blockingExecutor));
    }

    private HttpResponse<?> refresh(AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword) {
        OauthApplicationEntity application = clientAuthenticator.authenticate(accessTokenRequest, clientPassword);
        Object refreshToken = accessTokenRequest.get(GRANT_TYPE);
        if (refreshToken == null || refreshToken.toString().isBlank()) {
            throw new TokenErrorResponseException(TokenError.INVALID_REQUEST, "refresh_token is required");
        }
        String tokenHash = Hashes.sha256(refreshToken.toString());
        RefreshTokenEntity token = refreshTokenRepository.findById(tokenHash)
            .filter(found -> found.clientId().equals(application.clientId()))
            .orElseThrow(RefreshTokenGrantTypeHandler::invalidGrant);
        // a refresh token is used once: only the request which revokes it gets new tokens
        if (token.revoked() || refreshTokenRepository.revoke(tokenHash) != 1) {
            throw invalidGrant();
        }
        return tokenIssuer.issue(token.username(), Scopes.split(token.roles()), token.clientId(), Scopes.split(token.scopes()));
    }

    private static TokenErrorResponseException invalidGrant() {
        return new TokenErrorResponseException(TokenError.INVALID_GRANT, "The refresh token is invalid, was revoked or was issued to another client");
    }
}
