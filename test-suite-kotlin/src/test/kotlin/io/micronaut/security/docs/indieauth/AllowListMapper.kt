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
import org.reactivestreams.Publisher
import reactor.core.publisher.Mono

//end::clazz[]
@Requires(property = "spec.name", value = "AllowListMapperTest")
//tag::clazz[]
@Replaces(IndieAuthAuthenticationMapper::class) // <1>
@Singleton
class AllowListMapper(
    @Property(name = "app.admins") private val admins: Set<String> // <2>
) : IndieAuthAuthenticationMapper {

    override fun createAuthenticationResponse(profile: IndieAuthProfile, state: State?): Publisher<AuthenticationResponse> {
        if (admins.contains(profile.me())) { // <3>
            return Mono.just(AuthenticationResponse.success(profile.me(), listOf("ADMIN"),
                mapOf("oauth2Provider" to "indieauth", "me" to profile.me()))) // <4>
        }
        return Mono.just(AuthenticationResponse.failure("unknown user")) // <5>
    }
}
//end::clazz[]
