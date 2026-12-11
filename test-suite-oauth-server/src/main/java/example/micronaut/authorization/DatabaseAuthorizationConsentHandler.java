package example.micronaut.authorization;

import io.micronaut.http.HttpRequest;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.oauth2.client.OauthApplication;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeRequest;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationConsent;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationConsentHandler;
import io.micronaut.session.Session;
import io.micronaut.session.http.SessionForRequest;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;

import java.net.URI;
import java.util.Optional;

/**
 * Decides what the authorization endpoint of Micronaut Security does with a valid authorization request.
 *
 * <ul>
 * <li>The user already granted the application the scopes: the request is approved.</li>
 * <li>The user just declined on the consent page: the request is denied.</li>
 * <li>Otherwise the user is sent to the consent page with the parameters of the request.</li>
 * </ul>
 */
@Singleton
public class DatabaseAuthorizationConsentHandler implements AuthorizationConsentHandler {

    /**
     * The path of the consent page.
     */
    public static final String CONSENT_PATH = "/consent";

    private static final String DENIED_PREFIX = "oauth.consent.denied.";

    private final ConsentService consentService;

    DatabaseAuthorizationConsentHandler(ConsentService consentService) {
        this.consentService = consentService;
    }

    @Override
    public @NonNull AuthorizationConsent consent(@NonNull HttpRequest<?> request,
                                                 @NonNull Authentication authentication,
                                                 @NonNull OauthApplication application,
                                                 @NonNull AuthorizationCodeRequest authorizationRequest) {
        String clientId = authorizationRequest.clientId();
        Optional<Session> session = SessionForRequest.find(request);
        if (session.isPresent() && session.get().contains(deniedAttribute(clientId))) {
            session.get().remove(deniedAttribute(clientId));
            return AuthorizationConsent.denied();
        }
        if (consentService.isGranted(authentication.getName(), clientId, authorizationRequest.scopes())) {
            return AuthorizationConsent.approved(authorizationRequest.scopes());
        }
        return AuthorizationConsent.redirect(URI.create(CONSENT_PATH + "?" + request.getUri().getRawQuery()));
    }

    /**
     * Remembers, for the next authorization request of the application in this session, that the user declined.
     *
     * @param session The session of the user
     * @param clientId The client identifier of the application
     */
    static void deny(Session session, String clientId) {
        session.put(deniedAttribute(clientId), Boolean.TRUE);
    }

    private static String deniedAttribute(String clientId) {
        return DENIED_PREFIX + clientId;
    }
}
