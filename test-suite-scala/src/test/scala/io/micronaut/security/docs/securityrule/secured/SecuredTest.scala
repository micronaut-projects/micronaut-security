package io.micronaut.security.docs.securityrule.secured

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.http.{HttpRequest, HttpStatus}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.security.authentication.{AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse}
import io.micronaut.security.authentication.provider.HttpRequestAuthenticationProvider
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Singleton
import org.junit.jupiter.api.Assertions.{assertEquals, assertThrows}
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "SecuredTest")
@MicronautTest
class SecuredTest(@Client("/") httpClient: HttpClient):

  @Test
  def anonymousEndpointCanBeAccessedWithoutAuthentication(): Unit =
    assertEquals(HttpStatus.OK, httpClient.toBlocking.exchange(HttpRequest.GET[Any]("/example/anonymous")).status())

  @Test
  def authenticatedEndpointRequiresAnAuthenticatedUser(): Unit =
    val client = httpClient.toBlocking

    val ex = assertThrows(
      classOf[HttpClientResponseException],
      () => client.exchange(HttpRequest.GET[Any]("/example/authenticated"))
    )
    assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus)

    val rsp = client.exchange(HttpRequest.GET[Any]("/example/authenticated").basicAuth("user", "password"))
    assertEquals(HttpStatus.OK, rsp.status())

  @Test
  def adminEndpointRequiresOneOfTheRoles(): Unit =
    val client = httpClient.toBlocking

    var ex = assertThrows(classOf[HttpClientResponseException], () => client.exchange(HttpRequest.GET[Any]("/example/admin")))
    assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus)

    ex = assertThrows(
      classOf[HttpClientResponseException],
      () => client.exchange(HttpRequest.GET[Any]("/example/admin").basicAuth("user", "password"))
    )
    assertEquals(HttpStatus.FORBIDDEN, ex.getStatus)

    val rsp = client.exchange(HttpRequest.GET[Any]("/example/admin").basicAuth("admin", "password"))
    assertEquals(HttpStatus.OK, rsp.status())

@Requires(property = "spec.name", value = "SecuredTest")
@Singleton
class AuthenticationProviderUserPassword[B] extends HttpRequestAuthenticationProvider[B]:

  override def authenticate(requestContext: HttpRequest[B], authRequest: AuthenticationRequest[String, String]): AuthenticationResponse =
    authRequest.getIdentity match
      case "user" => AuthenticationResponse.success("user")
      case "admin" => AuthenticationResponse.success("admin", java.util.List.of("ROLE_ADMIN"))
      case _ => AuthenticationResponse.failure(AuthenticationFailureReason.USER_NOT_FOUND)
