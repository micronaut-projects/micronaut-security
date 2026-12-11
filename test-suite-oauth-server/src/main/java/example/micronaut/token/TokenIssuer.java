package example.micronaut.token;

import example.micronaut.Scopes;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpResponse;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.token.generator.AccessRefreshTokenGenerator;
import io.micronaut.security.token.render.AccessRefreshToken;
import jakarta.inject.Singleton;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Issues the access token, a signed JWT, and the refresh token of a successful token request with the
 * {@link AccessRefreshTokenGenerator} of Micronaut Security.
 */
@Singleton
class TokenIssuer {

    /**
     * Name of the claim, and of the authentication attribute, with the client identifier. RFC 9068 Section 2.2.
     */
    static final String CLIENT_ID = "client_id";

    /**
     * Name of the claim, and of the authentication attribute, with the scopes granted. RFC 9068 Section 2.2.3.
     */
    static final String SCOPE = "scope";

    private final AccessRefreshTokenGenerator accessRefreshTokenGenerator;

    TokenIssuer(AccessRefreshTokenGenerator accessRefreshTokenGenerator) {
        this.accessRefreshTokenGenerator = accessRefreshTokenGenerator;
    }

    /**
     * @param username The user who granted the authorization
     * @param roles The roles of the user
     * @param clientId The client identifier of the application the tokens are issued to
     * @param scopes The scopes granted
     * @return The successful response of RFC 6749 Section 5.1
     */
    HttpResponse<?> issue(String username, Collection<String> roles, String clientId, Collection<String> scopes) {
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put(CLIENT_ID, clientId);
        attributes.put(SCOPE, Scopes.join(scopes));
        AccessRefreshToken tokens = accessRefreshTokenGenerator.generate(Authentication.build(username, roles, attributes))
            .orElseThrow(() -> new IllegalStateException("Could not generate the tokens"));
        return HttpResponse.ok(tokens)
            .header(HttpHeaders.CACHE_CONTROL, "no-store")
            .header(HttpHeaders.PRAGMA, "no-cache");
    }
}
