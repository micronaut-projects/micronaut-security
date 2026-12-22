# tag::clazz[]
from typing import Annotated

from jakarta.inject import Singleton
from micronaut.context.annotation import Property, Replaces, Requires
from micronaut.security.authentication import AuthenticationResponse
from micronaut.security.indieauth import IndieAuthAuthenticationMapper, IndieAuthProfile
from micronaut.security.oauth2.endpoint.authorization.state import State
from org.reactivestreams import Publisher
from reactor.core.publisher import Mono

# end::clazz[]
@Requires(property="spec.name", value="AllowListMapperTest")
# tag::clazz[]
@Replaces(IndieAuthAuthenticationMapper)  # <1>
@Singleton
class AllowListMapper(IndieAuthAuthenticationMapper):

    def __init__(self, admins: Annotated[set[str], Property(name="app.admins")]):  # <2>
        self.admins = admins

    def createAuthenticationResponse(self, profile: IndieAuthProfile, state: State | None) -> Publisher[AuthenticationResponse]:
        if profile.me() in self.admins:  # <3>
            return Mono.just(AuthenticationResponse.success(profile.me(), ["ADMIN"],
                                                            {"oauth2Provider": "indieauth", "me": profile.me()}))  # <4>
        return Mono.just(AuthenticationResponse.failure("unknown user"))  # <5>
# end::clazz[]
