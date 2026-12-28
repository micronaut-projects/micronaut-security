package io.micronaut.security.docs.securedexpressions

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.http.{HttpRequest, HttpStatus}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.security.testutils.authprovider.{MockAuthenticationProvider, SuccessAuthenticationScenario}
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Singleton
import org.junit.jupiter.api.Assertions.{assertEquals, assertThrows}
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "docexpressions")
@MicronautTest
class SecuredExpressionsTest(@Client("/") httpClient: HttpClient):

  @Test
  def authenticatedByEmail(): Unit =
    val client = httpClient.toBlocking

    val response = client.exchange(HttpRequest.GET[Any]("/authenticated/email").basicAuth("sherlock", "password"))
    assertEquals(HttpStatus.OK, response.status())

    var thrown = assertThrows(
      classOf[HttpClientResponseException],
      () => client.exchange(HttpRequest.GET[Any]("/authenticated/email").basicAuth("moriarty", "password"))
    )
    assertEquals(HttpStatus.FORBIDDEN, thrown.getStatus)

    thrown = assertThrows(
      classOf[HttpClientResponseException],
      () => client.exchange(HttpRequest.GET[Any]("/authenticated/email").basicAuth("watson", "password"))
    )
    assertEquals(HttpStatus.UNAUTHORIZED, thrown.getStatus)

@Requires(property = "spec.name", value = "docexpressions")
@Singleton
class AuthenticationProviderUserPassword extends MockAuthenticationProvider[HttpRequest[?], String, String](
  java.util.List.of(
    SuccessAuthenticationScenario(
      "sherlock",
      java.util.List.of("ROLE_ADMIN"),
      java.util.Map.of[String, Object]("email", "sherlock@micronaut.example")
    ),
    SuccessAuthenticationScenario(
      "moriarty",
      java.util.List.of("ROLE_ADMIN"),
      java.util.Map.of[String, Object]("email", "moriarty@micronaut.example")
    )
  )
)
