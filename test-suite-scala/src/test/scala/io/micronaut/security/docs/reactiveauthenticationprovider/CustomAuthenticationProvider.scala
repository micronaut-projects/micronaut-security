package io.micronaut.security.docs.reactiveauthenticationprovider

import io.micronaut.context.annotation.Requires
import io.micronaut.core.async.annotation.SingleResult
import io.micronaut.http.HttpRequest
import io.micronaut.security.authentication.{AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse}
import io.micronaut.security.authentication.provider.HttpRequestReactiveAuthenticationProvider
import jakarta.inject.Singleton
import org.reactivestreams.Publisher
import reactor.core.publisher.Mono

@Requires(property = "spec.name", value = "ReactiveAuthenticationProviderTest")
// tag::clazz[]
@Singleton
class CustomAuthenticationProvider[B] extends HttpRequestReactiveAuthenticationProvider[B]:

  @SingleResult
  override def authenticate(
    requestContext: HttpRequest[B],
    authRequest: AuthenticationRequest[String, String]
  ): Publisher[AuthenticationResponse] =
    val rsp =
      if authRequest.getIdentity == "user" && authRequest.getSecret == "password" then
        AuthenticationResponse.success("user")
      else
        AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH)
    Mono.create(emitter => emitter.success(rsp))
// end::clazz[]
