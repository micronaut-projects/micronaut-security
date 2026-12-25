from typing import Annotated

from jakarta.inject import Inject
from micronaut.context.annotation import Property
from micronaut.security.authentication import AuthenticationResponse
from micronaut.security.indieauth import IndieAuthAuthenticationMapper, IndieAuthProfile
from micronaut.test.extensions.junit5.annotation import MicronautTest
from org.junit.jupiter.api import Test
from reactor.core.publisher import Mono

from .AllowListMapper import AllowListMapper


@Property(name="spec.name", value="AllowListMapperTest")
@Property(name="app.admins", value="https://alice.example/")
@MicronautTest(startApplication=False)
class AllowListMapperTest:
    mapper: Annotated[IndieAuthAuthenticationMapper, Inject]

    @Test
    def test_replaces_the_default_mapper(self):
        assert isinstance(self.mapper, AllowListMapper)

    @Test
    def test_administrator_is_granted_the_role(self):
        response = self.map("https://alice.example/")
        assert response.isAuthenticated()
        authentication = response.getAuthentication().get()
        assert authentication.getName() == "https://alice.example/"
        assert list(authentication.getRoles()) == ["ADMIN"]
        attributes = authentication.getAttributes()
        assert attributes.size() == 2
        assert attributes.get("oauth2Provider") == "indieauth"
        assert attributes.get("me") == "https://alice.example/"

    @Test
    def test_other_users_are_refused(self):
        for me in ["https://mallory.example/", "https://attacker.example/alice.example/", "https://alice.example/evil/"]:
            response = self.map(me)
            assert not response.isAuthenticated(), me
            assert response.getMessage().get() == "unknown user"

    def map(self, me: str) -> AuthenticationResponse:
        return Mono.from_(self.mapper.createAuthenticationResponse(IndieAuthProfile(me, None, None), None)).block()
