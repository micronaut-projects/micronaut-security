package io.micronaut.security.docs.indieauth

import io.micronaut.context.annotation.Requires
//tag::clazz[]
import io.micronaut.context.annotation.Property
import io.micronaut.context.annotation.Replaces
import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.indieauth.IndieAuthAuthenticationMapper
import io.micronaut.security.indieauth.IndieAuthProfile
import io.micronaut.security.oauth2.endpoint.authorization.state.State
import jakarta.inject.Singleton
import org.jspecify.annotations.Nullable
import org.reactivestreams.Publisher
import reactor.core.publisher.Mono

//end::clazz[]
@Requires(property = "spec.name", value = "AllowListMapperTest")
//tag::clazz[]
@Replaces(IndieAuthAuthenticationMapper) // <1>
@Singleton
class AllowListMapper implements IndieAuthAuthenticationMapper {

    private final Set<String> admins

    AllowListMapper(@Property(name = "app.admins") Set<String> admins) { // <2>
        this.admins = admins
    }

    @Override
    Publisher<AuthenticationResponse> createAuthenticationResponse(IndieAuthProfile profile, @Nullable State state) {
        if (admins.contains(profile.me())) { // <3>
            return Mono.just(AuthenticationResponse.success(profile.me(), ["ADMIN"],
                [oauth2Provider: "indieauth", me: profile.me()] as Map<String, Object>)) // <4>
        }
        Mono.just(AuthenticationResponse.failure("unknown user")) // <5>
    }
}
//end::clazz[]
