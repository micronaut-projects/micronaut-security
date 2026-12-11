package example.micronaut.token;

import example.micronaut.application.OauthApplicationEntity;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.security.oauth2.client.ClientPassword;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.CodeChallengeVerifier;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.CodeChallengeVerifierResolver;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeDetails;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeStore;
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

import java.util.Objects;
import java.util.concurrent.ExecutorService;

/**
 * Redeems an authorization code for tokens: the {@code authorization_code} grant of RFC 6749 Section 4.1.3, with the
 * PKCE verification of RFC 7636 Section 4.6.
 *
 * <p>Micronaut Security has the token endpoint, which hands a request to the handler of its {@code grant_type}, but
 * it has no handler for this grant. This is the one of the sample.</p>
 */
@Named(AuthorizationCodeGrantTypeHandler.GRANT_TYPE)
@Singleton
class AuthorizationCodeGrantTypeHandler implements ReactiveGrantTypeHandler {

    static final String GRANT_TYPE = "authorization_code";

    private final ClientAuthenticator clientAuthenticator;
    private final AuthorizationCodeStore authorizationCodeStore;
    private final CodeChallengeVerifierResolver codeChallengeVerifierResolver;
    private final TokenIssuer tokenIssuer;
    private final ExecutorService blockingExecutor;

    AuthorizationCodeGrantTypeHandler(ClientAuthenticator clientAuthenticator,
                                      AuthorizationCodeStore authorizationCodeStore,
                                      CodeChallengeVerifierResolver codeChallengeVerifierResolver,
                                      TokenIssuer tokenIssuer,
                                      @Named(TaskExecutors.BLOCKING) ExecutorService blockingExecutor) {
        this.clientAuthenticator = clientAuthenticator;
        this.authorizationCodeStore = authorizationCodeStore;
        this.codeChallengeVerifierResolver = codeChallengeVerifierResolver;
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
        // the database is read with JDBC, which blocks
        return Mono.<HttpResponse<?>>fromCallable(() -> redeem(accessTokenRequest, clientPassword))
            .subscribeOn(Schedulers.fromExecutorService(blockingExecutor));
    }

    private HttpResponse<?> redeem(AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword) {
        // the client is authenticated first, so that a request which fails authentication does not use up the code
        OauthApplicationEntity application = clientAuthenticator.authenticate(accessTokenRequest, clientPassword);
        String code = accessTokenRequest.getCode();
        if (code == null || code.isBlank()) {
            throw new TokenErrorResponseException(TokenError.INVALID_REQUEST, "code is required");
        }
        AuthorizationCodeDetails details = authorizationCodeStore.consume(code);
        if (details == null) {
            throw invalidGrant("The authorization code is invalid, expired or was already used");
        }
        if (!details.clientId().equals(application.clientId())) {
            throw invalidGrant("The authorization code was issued to another client");
        }
        if (details.redirectUri() != null && !details.redirectUri().equals(accessTokenRequest.getRedirectUri())) {
            throw invalidGrant("redirect_uri does not match the redirect_uri of the authorization request");
        }
        verifyCodeChallenge(application, details, accessTokenRequest.getCodeVerifier());
        return tokenIssuer.issue(details.authentication().getName(),
            details.authentication().getRoles(),
            details.clientId(),
            details.scopes());
    }

    private void verifyCodeChallenge(OauthApplicationEntity application, AuthorizationCodeDetails details, @Nullable String codeVerifier) {
        if (details.codeChallenge() == null) {
            if (application.publicClient()) {
                // a public client has no secret: without PKCE nothing ties the code to the client which requested it
                throw invalidGrant("A public client must use PKCE");
            }
            return;
        }
        CodeChallengeVerifier verifier = codeChallengeVerifierResolver.find(details.codeChallengeMethod());
        if (verifier == null || !verifier.verify(codeVerifier, Objects.requireNonNull(details.codeChallenge()))) {
            throw invalidGrant("code_verifier does not match the code challenge of the authorization request");
        }
    }

    private static TokenErrorResponseException invalidGrant(String description) {
        return new TokenErrorResponseException(TokenError.INVALID_GRANT, description);
    }
}
