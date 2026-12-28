package io.micronaut.security.docs.authenticationparam

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.core.`type`.Argument
import io.micronaut.http.{HttpRequest, HttpStatus}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.security.authentication.{AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse}
import io.micronaut.security.authentication.provider.HttpRequestAuthenticationProvider
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Singleton
import org.junit.jupiter.api.Assertions.{assertEquals, assertFalse}
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "AuthenticationParamTest")
@MicronautTest
class AuthenticationParamTest:

  @Test
  def authenticationCanBeUsedAsAControllerParameterToGetTheLoggedInUser(@Client("/") httpClient: HttpClient): Unit =
    val client = httpClient.toBlocking
    val body = Argument.mapOf(classOf[String], classOf[Object])

    var rsp = client.exchange(HttpRequest.GET[Any]("/user/myinfo"), body)
    assertEquals(HttpStatus.OK, rsp.status())
    assertFalse(rsp.body().containsKey("username"))

    rsp = client.exchange(HttpRequest.GET[Any]("/user/myinfo").basicAuth("user", "password"), body)
    assertEquals(HttpStatus.OK, rsp.status())
    assertEquals("user", rsp.body().get("username"))
    assertEquals(java.util.List.of("ROLE_USER"), rsp.body().get("roles"))

@Requires(property = "spec.name", value = "AuthenticationParamTest")
@Singleton
class AuthenticationProviderUserPassword[B] extends HttpRequestAuthenticationProvider[B]:

  override def authenticate(requestContext: HttpRequest[B], authRequest: AuthenticationRequest[String, String]): AuthenticationResponse =
    if authRequest.getIdentity == "user" && authRequest.getSecret == "password" then
      AuthenticationResponse.success("user", java.util.List.of("ROLE_USER"))
    else AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH)
