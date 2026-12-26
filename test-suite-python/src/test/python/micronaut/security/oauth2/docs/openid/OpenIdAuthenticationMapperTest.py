from typing import Annotated

from com.nimbusds.jwt import JWTClaimsSet
from jakarta.inject import Inject, Named
from micronaut.context.annotation import Property
from micronaut.security.oauth2.endpoint.token.response import JWTOpenIdClaims, OpenIdTokenResponse
from micronaut.test.extensions.junit5.annotation import MicronautTest
from org.junit.jupiter.api import Test
from reactor.core.publisher import Flux

from .GlobalOpenIdAuthenticationMapper import GlobalOpenIdAuthenticationMapper
from .OktaAuthenticationMapper import OktaAuthenticationMapper


@Property(name="docs.classes", value="true")
@MicronautTest(startApplication=False)
class OpenIdAuthenticationMapperTest:
    globalMapper: Annotated[GlobalOpenIdAuthenticationMapper, Inject]
    oktaMapper: Annotated[OktaAuthenticationMapper, Inject, Named("okta")]

    @Test
    def test_the_username_is_the_provider_name_and_the_subject(self):
        claims = JWTOpenIdClaims(JWTClaimsSet.Builder().subject("248289761001").build())
        for mapper, provider in ((self.globalMapper, "google"), (self.oktaMapper, "okta")):
            response = Flux.from_(mapper.createAuthenticationResponse(provider, OpenIdTokenResponse(), claims, None)).blockFirst()
            assert response.getAuthentication().get().getName() == f"{provider}:248289761001"

    @Test
    def test_a_token_without_a_subject_is_a_failure(self):
        claims = JWTOpenIdClaims(JWTClaimsSet.Builder().build())
        for mapper, provider in ((self.globalMapper, "google"), (self.oktaMapper, "okta")):
            response = Flux.from_(mapper.createAuthenticationResponse(provider, OpenIdTokenResponse(), claims, None)).blockFirst()
            assert not response.isAuthenticated()
