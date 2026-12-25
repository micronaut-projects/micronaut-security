package io.micronaut.security.docs.indieauth

import io.micronaut.context.annotation.Requires
//tag::clazz[]
import io.micronaut.http.HttpRequest
import io.micronaut.http.MediaType
import io.micronaut.http.annotation.Controller
import io.micronaut.http.annotation.Get
import io.micronaut.http.annotation.Produces
import io.micronaut.security.annotation.Secured
import io.micronaut.security.indieauth.IndieAuthConfiguration
import io.micronaut.security.oauth2.url.OauthRouteUrlBuilder
import io.micronaut.security.rules.SecurityRule
import java.net.URI

//end::clazz[]
@Requires(property = "spec.name", value = "ClientMetadataControllerTest")
//tag::clazz[]
@Controller("/indieauth/client") // <1>
@Secured(SecurityRule.IS_ANONYMOUS)
class ClientMetadataController(
    private val configuration: IndieAuthConfiguration,
    private val oauthRouteUrlBuilder: OauthRouteUrlBuilder<HttpRequest<*>>
) {

    @Get
    @Produces(MediaType.APPLICATION_JSON)
    fun metadata(): Map<String, Any> {
        val clientId = URI.create(configuration.clientId)
        return mapOf(
            "client_id" to clientId.toString(), // <2>
            "client_name" to "Example App",
            "client_uri" to clientId.resolve("/").toString(),
            "redirect_uris" to listOf(clientId.resolve(oauthRouteUrlBuilder.buildCallbackUri("indieauth")).toString())) // <3>
    }
}
//end::clazz[]
