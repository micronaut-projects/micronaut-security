# tag::clazz[]
from java.net import URI
from micronaut.context.annotation import Requires
from micronaut.http import HttpRequest, MediaType
from micronaut.http.annotation import Controller, Get, Produces
from micronaut.security.annotation import Secured
from micronaut.security.indieauth import IndieAuthConfiguration
from micronaut.security.oauth2.url import OauthRouteUrlBuilder
from micronaut.security.rules import SecurityRule

# end::clazz[]
@Requires(property="spec.name", value="ClientMetadataControllerTest")
# tag::clazz[]
@Controller("/indieauth/client")  # <1>
@Secured(SecurityRule.IS_ANONYMOUS)
class ClientMetadataController:

    def __init__(self, configuration: IndieAuthConfiguration, oauthRouteUrlBuilder: OauthRouteUrlBuilder[HttpRequest]):
        self.configuration = configuration
        self.oauthRouteUrlBuilder = oauthRouteUrlBuilder

    @Get
    @Produces(MediaType.APPLICATION_JSON)
    def metadata(self) -> dict:
        clientId = URI.create(self.configuration.getClientId())
        return {
            "client_id": clientId.toString(),  # <2>
            "client_name": "Example App",
            "client_uri": clientId.resolve("/").toString(),
            "redirect_uris": [clientId.resolve(self.oauthRouteUrlBuilder.buildCallbackUri("indieauth")).toString()],  # <3>
        }
# end::clazz[]
