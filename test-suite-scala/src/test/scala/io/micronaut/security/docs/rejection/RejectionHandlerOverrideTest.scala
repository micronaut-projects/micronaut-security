package io.micronaut.security.docs.rejection

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.http.HttpRequest
import io.micronaut.http.annotation.{Controller, Get}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.security.annotation.Secured
import io.micronaut.security.rules.SecurityRule
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import org.junit.jupiter.api.Assertions.{assertEquals, assertThrows}
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "RejectionHandlerOverrideTest")
@MicronautTest
class RejectionHandlerOverrideTest:

  @Test
  def theRejectionHandlerCanBeOverridden(@Client("/") httpClient: HttpClient): Unit =
    val ex = assertThrows(
      classOf[HttpClientResponseException],
      () => httpClient.toBlocking.exchange(HttpRequest.GET[Any]("/rejection-handler"))
    )
    assertEquals("Example Header", ex.getResponse.header("X-Reason"))

@Requires(property = "spec.name", value = "RejectionHandlerOverrideTest")
@Secured(Array(SecurityRule.IS_AUTHENTICATED))
@Controller("/rejection-handler")
class SecuredResource:

  @Get
  def foo(): String = ""
