from typing import Annotated

from java.util import Map
from jakarta.inject import Inject
from micronaut.context.annotation import Property
from micronaut.core.type import Argument
from micronaut.http import HttpRequest
from micronaut.http.client import HttpClient
from micronaut.http.client.annotation import Client
from micronaut.test.extensions.junit5.annotation import MicronautTest
from org.junit.jupiter.api import Test

REDIRECT_URI = "https://app.example/oauth/callback/indieauth"


@Property(name="spec.name", value="ClientMetadataControllerTest")
@Property(name="micronaut.security.authentication", value="cookie")
@Property(name="micronaut.security.token.jwt.signatures.secret.generator.secret", value="test-fixture-not-a-secret-test-fixture-not-a-secret")
@Property(name="micronaut.security.indieauth.client-id", value="https://app.example/indieauth/client")
@MicronautTest
class ClientMetadataControllerTest:
    httpClient: Annotated[HttpClient, Inject, Client("/")]

    @Test
    def test_client_metadata(self):
        metadata = self.httpClient.toBlocking().retrieve(HttpRequest.GET("/indieauth/client"), Argument.of(Map))
        assert metadata.size() == 4
        assert metadata.get("client_id") == "https://app.example/indieauth/client"
        assert metadata.get("client_name") == "Example App"
        assert metadata.get("client_uri") == "https://app.example/"
        assert list(metadata.get("redirect_uris")) == [REDIRECT_URI]

    @Test
    def test_redirect_uris_ignore_the_host_of_the_request(self):
        request = HttpRequest.GET("/indieauth/client").header("Host", "attacker.example").header("X-Forwarded-Host", "attacker.example")
        metadata = self.httpClient.toBlocking().retrieve(request, Argument.of(Map))
        assert list(metadata.get("redirect_uris")) == [REDIRECT_URI]
