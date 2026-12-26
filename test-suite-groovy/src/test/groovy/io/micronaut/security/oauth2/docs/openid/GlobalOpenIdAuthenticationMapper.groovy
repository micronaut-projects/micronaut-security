package io.micronaut.security.oauth2.docs.openid

import io.micronaut.context.annotation.Replaces
import io.micronaut.context.annotation.Requires
import org.jspecify.annotations.NonNull
import org.jspecify.annotations.Nullable

//tag::clazz[]

import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.oauth2.endpoint.authorization.state.State
import io.micronaut.security.oauth2.endpoint.token.response.DefaultOpenIdAuthenticationMapper
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdClaims
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse
import jakarta.inject.Singleton
import org.reactivestreams.Publisher
import reactor.core.publisher.Flux

@Singleton
@Replaces(DefaultOpenIdAuthenticationMapper.class)
//end::clazz[]
@Requires(property = "docs.classes")
//tag::clazz[]
class GlobalOpenIdAuthenticationMapper implements OpenIdAuthenticationMapper {

    @Override
    @NonNull
    Publisher<AuthenticationResponse> createAuthenticationResponse(String providerName, OpenIdTokenResponse tokenResponse, OpenIdClaims openIdClaims, @Nullable State state) {
        String subject = openIdClaims.subject
        if (subject == null) {
            return Flux.just(AuthenticationResponse.failure("The ID token has no subject"))
        }
        return Flux.just(AuthenticationResponse.success(providerName + ":" + subject))
    }
}
//end::clazz[]
