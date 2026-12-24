package io.micronaut.security.oauth2.docs.openid

// tag::clazz[]
import io.micronaut.context.annotation.Replaces
import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.oauth2.endpoint.authorization.state.State
import io.micronaut.security.oauth2.endpoint.token.response.{DefaultOpenIdAuthenticationMapper, OpenIdAuthenticationMapper, OpenIdClaims, OpenIdTokenResponse}
import jakarta.inject.Singleton
import org.jspecify.annotations.Nullable
import org.reactivestreams.Publisher
import reactor.core.publisher.Flux

@Singleton
@Replaces(classOf[DefaultOpenIdAuthenticationMapper])
class GlobalOpenIdAuthenticationMapper extends OpenIdAuthenticationMapper:

  override def createAuthenticationResponse(
    providerName: String,
    tokenResponse: OpenIdTokenResponse,
    openIdClaims: OpenIdClaims,
    @Nullable state: State
  ): Publisher[AuthenticationResponse] =
    val subject = openIdClaims.getSubject
    if subject == null then
      Flux.just(AuthenticationResponse.failure("The ID token has no subject"))
    else
      Flux.just(AuthenticationResponse.success(providerName + ":" + subject))
// end::clazz[]
