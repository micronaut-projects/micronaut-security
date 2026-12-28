package io.micronaut.security.docs.blockingauthenticationprovider

import io.micronaut.context.annotation.Requires
import io.micronaut.http.HttpRequest
import io.micronaut.security.authentication.{AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse}
import io.micronaut.security.authentication.provider.HttpRequestAuthenticationProvider
import jakarta.inject.Singleton

@Requires(property = "spec.name", value = "AuthenticationProviderTest")
// tag::clazz[]
@Singleton
class CustomAuthenticationProvider[B] extends HttpRequestAuthenticationProvider[B]:

  override def authenticate(
    requestContext: HttpRequest[B],
    authRequest: AuthenticationRequest[String, String]
  ): AuthenticationResponse =
    if authRequest.getIdentity == "user" && authRequest.getSecret == "password" then
      AuthenticationResponse.success("user")
    else
      AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH)
// end::clazz[]
