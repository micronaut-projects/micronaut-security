package io.micronaut.security.docs.managementendpoints

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.core.util.StringUtils
import io.micronaut.http.{HttpRequest, HttpStatus}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.security.testutils.authprovider.{MockAuthenticationProvider, SuccessAuthenticationScenario}
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Singleton
import org.junit.jupiter.api.Assertions.{assertEquals, assertThrows, assertTrue}
import org.junit.jupiter.api.Test

@Property(name = "endpoints.health.sensitive", value = StringUtils.FALSE)
@Property(name = "endpoints.health.enabled", value = StringUtils.TRUE)
@Property(name = "endpoints.loggers.sensitive", value = StringUtils.TRUE)
@Property(name = "endpoints.loggers.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.enabled", value = StringUtils.FALSE)
@Property(name = "spec.name", value = "LoggersTest")
@MicronautTest
class LoggersTest(@Client("/") httpClient: HttpClient):

  @Test
  def healthEndpointIsNotSecured(): Unit =
    assertEquals(HttpStatus.OK, httpClient.toBlocking.exchange(HttpRequest.GET[Any]("/health")).status())

  @Test
  def loggersEndpointIsSecured(): Unit =
    val thrown = assertThrows(
      classOf[HttpClientResponseException],
      () => httpClient.toBlocking.exchange(HttpRequest.GET[Any]("/loggers"))
    )
    assertEquals(HttpStatus.UNAUTHORIZED, thrown.getStatus)

  @Test
  def loggersEndpointIsAccessibleForUsersWithRoleROLE_SYSTEM(): Unit =
    val request = HttpRequest.GET[Any]("/loggers").basicAuth("system", "password")
    val response = httpClient.toBlocking.exchange(request, classOf[java.util.Map[String, Object]])

    assertEquals(HttpStatus.OK, response.status())
    assertTrue(response.body().containsKey("levels"))
    assertTrue(response.body().containsKey("loggers"))

  @Test
  def loggersEndpointIsNotAccessibleForUsersWithoutRoleROLE_SYSTEM(): Unit =
    val thrown = assertThrows(
      classOf[HttpClientResponseException],
      () => httpClient.toBlocking.exchange(HttpRequest.GET[Any]("/loggers").basicAuth("user", "password"))
    )
    assertEquals(HttpStatus.FORBIDDEN, thrown.getStatus)

@Requires(property = "spec.name", value = "LoggersTest")
@Singleton
class AuthenticationProviderUserPassword extends MockAuthenticationProvider[HttpRequest[?], String, String](
  java.util.List.of(
    SuccessAuthenticationScenario("user"),
    SuccessAuthenticationScenario("system", java.util.List.of("ROLE_SYSTEM"))
  )
)
