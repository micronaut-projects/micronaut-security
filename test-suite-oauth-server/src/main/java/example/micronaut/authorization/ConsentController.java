package example.micronaut.authorization;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.Produces;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.oauth2.endpoint.authorization.AuthorizationControllerConfiguration;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationRequestValidator;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.session.Session;
import io.micronaut.views.ModelAndView;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The consent page. Micronaut Security does not ship one: its authorization endpoint asks the
 * {@link DatabaseAuthorizationConsentHandler}, which sends the user here with the parameters of the authorization
 * request.
 *
 * <p>The parameters come from the browser, so both actions validate them again with the
 * {@link AuthorizationRequestValidator} of Micronaut Security. Once the user decides, the decision is saved and the
 * user goes back to the authorization endpoint with the same parameters. The authorization endpoint, not this
 * controller, redirects to the application.</p>
 */
@Secured(SecurityRule.IS_AUTHENTICATED)
@ExecuteOn(TaskExecutors.BLOCKING)
@Produces(MediaType.TEXT_HTML)
@Controller(DatabaseAuthorizationConsentHandler.CONSENT_PATH)
class ConsentController {

    private static final String DECISION = "decision";
    private static final String ALLOW = "allow";

    private final AuthorizationRequestValidator authorizationRequestValidator;
    private final AuthorizationControllerConfiguration authorizationControllerConfiguration;
    private final ConsentService consentService;

    ConsentController(AuthorizationRequestValidator authorizationRequestValidator,
                      AuthorizationControllerConfiguration authorizationControllerConfiguration,
                      ConsentService consentService) {
        this.authorizationRequestValidator = authorizationRequestValidator;
        this.authorizationControllerConfiguration = authorizationControllerConfiguration;
        this.consentService = consentService;
    }

    @Get
    HttpResponse<?> consent(HttpRequest<?> request) {
        if (!(authorizationRequestValidator.validate(request.getParameters()) instanceof AuthorizationRequestValidator.Result.Valid valid)) {
            // the authorization endpoint reports what is wrong with the request
            return HttpResponse.seeOther(authorizationEndpoint(request));
        }
        Map<String, Object> model = new LinkedHashMap<>();
        model.put("application", valid.application());
        model.put("scopes", valid.request().scopes());
        model.put("redirectUri", valid.request().resolvedRedirectUri());
        model.put("action", DatabaseAuthorizationConsentHandler.CONSENT_PATH + "?" + request.getUri().getRawQuery());
        return HttpResponse.ok(new ModelAndView<>("consent", model));
    }

    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Post
    HttpResponse<?> decide(HttpRequest<?> request, Authentication authentication, Session session, @Body Map<String, String> form) {
        if (authorizationRequestValidator.validate(request.getParameters()) instanceof AuthorizationRequestValidator.Result.Valid valid) {
            String clientId = valid.request().clientId();
            if (ALLOW.equals(form.get(DECISION))) {
                consentService.grant(authentication.getName(), clientId, valid.request().scopes());
            } else {
                DatabaseAuthorizationConsentHandler.deny(session, clientId);
            }
        }
        return HttpResponse.seeOther(authorizationEndpoint(request));
    }

    private URI authorizationEndpoint(HttpRequest<?> request) {
        return URI.create(authorizationControllerConfiguration.getPath() + "?" + request.getUri().getRawQuery());
    }
}
