package io.micronaut.security.docs.indieauth;

import io.micronaut.context.annotation.Requires;
//tag::clazz[]
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Produces;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.indieauth.IndieAuthConfiguration;
import io.micronaut.security.oauth2.url.OauthRouteUrlBuilder;
import io.micronaut.security.rules.SecurityRule;

import java.net.URI;
import java.util.List;
import java.util.Map;

//end::clazz[]
@Requires(property = "spec.name", value = "ClientMetadataControllerTest")
//tag::clazz[]
@Controller("/indieauth/client") // <1>
@Secured(SecurityRule.IS_ANONYMOUS)
class ClientMetadataController {

    private final IndieAuthConfiguration configuration;
    private final OauthRouteUrlBuilder<HttpRequest<?>> oauthRouteUrlBuilder;

    ClientMetadataController(IndieAuthConfiguration configuration,
                             OauthRouteUrlBuilder<HttpRequest<?>> oauthRouteUrlBuilder) {
        this.configuration = configuration;
        this.oauthRouteUrlBuilder = oauthRouteUrlBuilder;
    }

    @Get
    @Produces(MediaType.APPLICATION_JSON)
    Map<String, Object> metadata() {
        URI clientId = URI.create(configuration.getClientId());
        return Map.of(
            "client_id", clientId.toString(), // <2>
            "client_name", "Example App",
            "client_uri", clientId.resolve("/").toString(),
            "redirect_uris", List.of(clientId.resolve(oauthRouteUrlBuilder.buildCallbackUri("indieauth")).toString())); // <3>
    }
}
//end::clazz[]
