package io.micronaut.security.oauth2.docs.openid

import io.micronaut.context.annotation.Requires
import org.jspecify.annotations.NonNull
import org.jspecify.annotations.Nullable
import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.oauth2.endpoint.authorization.state.State;

//tag::clazz[]

import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdClaims
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse
import jakarta.inject.Named
import jakarta.inject.Singleton
import org.reactivestreams.Publisher
import reactor.core.publisher.Flux

@Singleton
@Named("okta") // <1>
//end::clazz[]
@Requires(property = "docs.classes")
//tag::clazz[]
class OktaAuthenticationMapper implements OpenIdAuthenticationMapper {

    @Override
    @NonNull
    Publisher<AuthenticationResponse> createAuthenticationResponse(String providerName, // <2>
                                                                   OpenIdTokenResponse tokenResponse, // <3>
                                                                   OpenIdClaims openIdClaims, // <4>
                                                                   @Nullable State state) { // <5>
        String subject = openIdClaims.subject
        if (subject == null) {
            return Flux.just(AuthenticationResponse.failure("The ID token has no subject"))
        }
        Flux.just(AuthenticationResponse.success(providerName + ":" + subject)) // <6>
    }
}
//end::clazz[]
