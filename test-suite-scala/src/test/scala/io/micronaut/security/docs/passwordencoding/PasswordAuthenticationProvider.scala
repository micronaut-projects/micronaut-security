package io.micronaut.security.docs.passwordencoding

import io.micronaut.context.annotation.Requires
import io.micronaut.http.HttpRequest
import io.micronaut.security.authentication.{AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse}
import io.micronaut.security.authentication.provider.HttpRequestExecutorAuthenticationProvider
import io.micronaut.security.password.PasswordEncoder
import jakarta.inject.Singleton

import java.util.UUID

@Requires(property = "spec.name", value = "PasswordEncodingTest")
// tag::clazz[]
@Singleton
class PasswordAuthenticationProvider[B](userStore: UserStore, passwordEncoder: PasswordEncoder)
  extends HttpRequestExecutorAuthenticationProvider[B]:

  private val unknownUserPassword = passwordEncoder.encode(UUID.randomUUID().toString) // <1>

  override def authenticate(
    requestContext: HttpRequest[B],
    authRequest: AuthenticationRequest[String, String]
  ): AuthenticationResponse =
    val encodedPassword = userStore.findEncodedPassword(authRequest.getIdentity)
    val matches = passwordEncoder.matches(
      authRequest.getSecret,
      encodedPassword.getOrElse(unknownUserPassword) // <2>
    )
    if encodedPassword.isDefined && matches then
      AuthenticationResponse.success(authRequest.getIdentity)
    else
      AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH) // <3>
// end::clazz[]
