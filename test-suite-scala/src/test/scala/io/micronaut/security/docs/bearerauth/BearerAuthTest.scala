package io.micronaut.security.docs.bearerauth

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.core.`type`.Argument
import io.micronaut.http.{HttpRequest, HttpStatus}
import io.micronaut.http.annotation.{Controller, Get}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.security.annotation.Secured
import io.micronaut.security.authentication.{AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse, UsernamePasswordCredentials}
import io.micronaut.security.authentication.provider.HttpRequestAuthenticationProvider
import io.micronaut.security.rules.SecurityRule
import io.micronaut.security.token.render.BearerAccessRefreshToken
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Singleton
import org.junit.jupiter.api.Assertions.{assertEquals, assertNotNull}
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "BearerAuthTest")
@Property(name = "micronaut.security.authentication", value = "bearer")
@Property(name = "micronaut.security.token.jwt.signatures.secret.generator.secret", value = "pleaseChangeThisSecretForANewOne")
@MicronautTest
class BearerAuthTest:

  @Test
  def bearerAuthSetsTheAuthorizationHeaderWithTheBearerToken(@Client("/") httpClient: HttpClient): Unit =
    val client = httpClient.toBlocking
    val credentials = UsernamePasswordCredentials("sherlock", "password")
    val rsp = client.exchange(HttpRequest.POST("/login", credentials), classOf[BearerAccessRefreshToken])
    assertEquals(HttpStatus.OK, rsp.status())
    assertNotNull(rsp.body())

    // tag::bearerAuth[]
    val accessToken = rsp.body().getAccessToken
    val books = client.retrieve(
      HttpRequest.GET[Any]("/api/gateway").bearerAuth(accessToken),
      Argument.listOf(classOf[Book])
    )
    // end::bearerAuth[]

    assertEquals(2, books.size())

@Requires(property = "spec.name", value = "BearerAuthTest")
@Secured(Array(SecurityRule.IS_AUTHENTICATED))
@Controller("/api")
class GatewayController:

  @Get("/gateway")
  def findAll(): List[Book] = List(
    Book("1491950358", "Building Microservices"),
    Book("1680502395", "Release It!")
  )

@Requires(property = "spec.name", value = "BearerAuthTest")
@Singleton
class AuthenticationProviderUserPassword[B] extends HttpRequestAuthenticationProvider[B]:

  override def authenticate(requestContext: HttpRequest[B], authRequest: AuthenticationRequest[String, String]): AuthenticationResponse =
    if authRequest.getIdentity == "sherlock" && authRequest.getSecret == "password" then AuthenticationResponse.success("sherlock")
    else AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH)
