package example.micronaut.web;

import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.views.View;

import java.util.Map;

/**
 * Renders the login form. The form is submitted to the login endpoint of Micronaut Security, which sends the user
 * back here if the credentials are wrong.
 */
@Secured(SecurityRule.IS_ANONYMOUS)
@Controller("/login")
class LoginViewController {

    @View("login")
    @Get
    Map<String, Object> login() {
        return Map.of("failed", false);
    }

    @View("login")
    @Get("/authFailed")
    Map<String, Object> authFailed() {
        return Map.of("failed", true);
    }
}
