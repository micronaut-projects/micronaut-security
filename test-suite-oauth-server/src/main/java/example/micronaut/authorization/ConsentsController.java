package example.micronaut.authorization;

import example.micronaut.Scopes;
import example.micronaut.application.OauthApplicationEntity;
import example.micronaut.application.OauthApplicationRepository;
import example.micronaut.token.RefreshTokenRevoker;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.PathVariable;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.Produces;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.views.ModelAndView;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Lets a logged in user see which applications they authorized and withdraw an authorization. Withdrawing it also
 * revokes the refresh tokens of the application for the user.
 */
@Secured(SecurityRule.IS_AUTHENTICATED)
@ExecuteOn(TaskExecutors.BLOCKING)
@Produces(MediaType.TEXT_HTML)
@Controller("/consents")
class ConsentsController {

    private final ConsentService consentService;
    private final OauthApplicationRepository applicationRepository;
    private final RefreshTokenRevoker refreshTokenRevoker;

    ConsentsController(ConsentService consentService,
                       OauthApplicationRepository applicationRepository,
                       RefreshTokenRevoker refreshTokenRevoker) {
        this.consentService = consentService;
        this.applicationRepository = applicationRepository;
        this.refreshTokenRevoker = refreshTokenRevoker;
    }

    @Get
    ModelAndView<Map<String, Object>> list(Authentication authentication) {
        List<GrantedConsent> consents = consentService.findByUsername(authentication.getName()).stream()
            .map(consent -> new GrantedConsent(consent.id(),
                applicationRepository.findById(consent.clientId()).map(OauthApplicationEntity::name).orElse(consent.clientId()),
                Scopes.split(consent.scopes())))
            .toList();
        Map<String, Object> model = new LinkedHashMap<>();
        model.put("consents", consents);
        return new ModelAndView<>("consents/list", model);
    }

    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Post("/{id}/revoke")
    HttpResponse<?> revoke(Authentication authentication, @PathVariable Long id) {
        return consentService.revoke(id, authentication.getName())
            .<HttpResponse<?>>map(consent -> {
                refreshTokenRevoker.revoke(authentication.getName(), consent.clientId());
                return HttpResponse.seeOther(URI.create("/consents"));
            })
            .orElseGet(HttpResponse::notFound);
    }
}
