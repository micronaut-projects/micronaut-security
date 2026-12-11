package example.micronaut.application;

import io.micronaut.context.LocalizedMessageSource;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Body;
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
import io.micronaut.validation.validator.Validator;
import io.micronaut.views.ModelAndView;
import jakarta.validation.ConstraintViolation;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Lets a logged in user register applications, the OAuth 2.0 clients, and manage the ones they registered.
 */
@Secured(SecurityRule.IS_AUTHENTICATED)
@ExecuteOn(TaskExecutors.BLOCKING)
@Produces(MediaType.TEXT_HTML)
@Controller("/applications")
class ApplicationsController {

    private static final URI LIST = URI.create("/applications");

    private final OauthApplicationService service;
    private final Validator validator;
    private final LocalizedMessageSource messageSource;

    ApplicationsController(OauthApplicationService service, Validator validator, LocalizedMessageSource messageSource) {
        this.service = service;
        this.validator = validator;
        this.messageSource = messageSource;
    }

    @Get
    ModelAndView<Map<String, Object>> list(Authentication authentication) {
        Map<String, Object> model = new LinkedHashMap<>();
        model.put("applications", service.findByOwner(authentication.getName()));
        return new ModelAndView<>("applications/list", model);
    }

    @Get("/new")
    ModelAndView<Map<String, Object>> create() {
        return form(message("applications.form.title.register"), "/applications", OauthApplicationForm.empty(), true, List.of());
    }

    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Post
    HttpResponse<?> save(Authentication authentication, @Body OauthApplicationForm form) {
        List<String> errors = validate(form);
        if (!errors.isEmpty()) {
            return HttpResponse.unprocessableEntity().body(form(message("applications.form.title.register"), "/applications", form, true, errors));
        }
        RegisteredApplication registered = service.register(authentication.getName(), form);
        Map<String, Object> model = new LinkedHashMap<>();
        model.put("application", registered.application());
        model.put("clientSecret", registered.clientSecret());
        return HttpResponse.created(new ModelAndView<>("applications/created", model));
    }

    @Get("/{clientId}/edit")
    HttpResponse<?> edit(Authentication authentication, @PathVariable String clientId) {
        return service.findByClientIdAndOwner(clientId, authentication.getName())
            .<HttpResponse<?>>map(application -> HttpResponse.ok(form(message("applications.form.title.edit", application.name()), "/applications/" + clientId, OauthApplicationForm.of(application), false, List.of())))
            .orElseGet(HttpResponse::notFound);
    }

    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Post("/{clientId}")
    HttpResponse<?> update(Authentication authentication, @PathVariable String clientId, @Body OauthApplicationForm form) {
        List<String> errors = validate(form);
        if (!errors.isEmpty()) {
            return HttpResponse.unprocessableEntity().body(form(message("applications.form.title.editUnnamed"), "/applications/" + clientId, form, false, errors));
        }
        return service.update(clientId, authentication.getName(), form)
            ? HttpResponse.seeOther(LIST)
            : HttpResponse.status(HttpStatus.NOT_FOUND);
    }

    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Post("/{clientId}/delete")
    HttpResponse<?> delete(Authentication authentication, @PathVariable String clientId) {
        return service.delete(clientId, authentication.getName())
            ? HttpResponse.seeOther(LIST)
            : HttpResponse.status(HttpStatus.NOT_FOUND);
    }

    private List<String> validate(OauthApplicationForm form) {
        List<String> errors = new ArrayList<>();
        for (ConstraintViolation<OauthApplicationForm> violation : validator.validate(form)) {
            errors.add(messageSource.getMessageOrDefault(code(violation), violation.getMessage()));
        }
        for (FormError error : service.urlErrors(form)) {
            errors.add(message(error.code(), error.arguments().toArray()));
        }
        return errors;
    }

    /**
     * The message of each constraint of {@link OauthApplicationForm} is the key of its copy, in braces.
     */
    private static String code(ConstraintViolation<?> violation) {
        String template = violation.getMessageTemplate();
        return template.startsWith("{") && template.endsWith("}") ? template.substring(1, template.length() - 1) : template;
    }

    private String message(String code, Object... variables) {
        return messageSource.getMessageOrDefault(code, code, variables);
    }

    private static ModelAndView<Map<String, Object>> form(String title, String action, OauthApplicationForm form, boolean registering, List<String> errors) {
        Map<String, Object> model = new LinkedHashMap<>();
        model.put("title", title);
        model.put("action", action);
        model.put("form", form);
        model.put("registering", registering);
        model.put("errors", errors);
        return new ModelAndView<>("applications/form", model);
    }
}
