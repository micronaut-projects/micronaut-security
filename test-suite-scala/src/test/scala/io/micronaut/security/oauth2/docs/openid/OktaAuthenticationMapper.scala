package io.micronaut.security.oauth2.docs.openid

// tag::clazz[]
import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.oauth2.endpoint.authorization.state.State
import io.micronaut.security.oauth2.endpoint.token.response.{OpenIdAuthenticationMapper, OpenIdClaims, OpenIdTokenResponse}
import jakarta.inject.{Named, Singleton}
import org.jspecify.annotations.Nullable
import org.reactivestreams.Publisher
import reactor.core.publisher.Flux

@Singleton
@Named("okta") // <1>
class OktaAuthenticationMapper extends OpenIdAuthenticationMapper:

  override def createAuthenticationResponse(
    providerName: String, // <2>
    tokenResponse: OpenIdTokenResponse, // <3>
    openIdClaims: OpenIdClaims, // <4>
    @Nullable state: State // <5>
  ): Publisher[AuthenticationResponse] =
    val subject = openIdClaims.getSubject
    if subject == null then
      Flux.just(AuthenticationResponse.failure("The ID token has no subject"))
    else
      Flux.just(AuthenticationResponse.success(providerName + ":" + subject)) // <6>
// end::clazz[]
