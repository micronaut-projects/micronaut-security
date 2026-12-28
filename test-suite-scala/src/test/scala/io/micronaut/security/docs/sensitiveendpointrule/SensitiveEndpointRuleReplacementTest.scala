package io.micronaut.security.docs.sensitiveendpointrule

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.core.util.StringUtils
import io.micronaut.http.{HttpRequest, HttpStatus}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.security.testutils.authprovider.{MockAuthenticationProvider, SuccessAuthenticationScenario}
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Singleton
import org.junit.jupiter.api.Assertions.{assertEquals, assertThrows}
import org.junit.jupiter.api.Test

@Property(name = "micronaut.security.oauth2.enabled", value = StringUtils.FALSE)
@Property(name = "endpoints.beans.enabled", value = StringUtils.TRUE)
@Property(name = "endpoints.beans.sensitive", value = StringUtils.TRUE)
@Property(name = "spec.name", value = "SensitiveEndpointRuleReplacementTest")
@MicronautTest
class SensitiveEndpointRuleReplacementTest(@Client("/") httpClient: HttpClient):

  @Test
  def testAccessingASensitiveEndpointWithAuthenticationAndASensitiveEndpointRuleReplacementWorks(): Unit =
    val client = httpClient.toBlocking

    val thrown = assertThrows(classOf[HttpClientResponseException], () => client.exchange(HttpRequest.GET[Any]("/beans")))
    assertEquals(HttpStatus.UNAUTHORIZED, thrown.getStatus)

    val response = client.exchange(HttpRequest.GET[Any]("/beans").basicAuth("user", "password"))
    assertEquals(HttpStatus.OK, response.status())

@Requires(property = "spec.name", value = "SensitiveEndpointRuleReplacementTest")
@Singleton
class AuthenticationProviderUserPassword extends MockAuthenticationProvider[HttpRequest[?], String, String](
  java.util.List.of(SuccessAuthenticationScenario("user"))
)
