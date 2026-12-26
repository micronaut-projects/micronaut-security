package io.micronaut.security.docs.reactiveauthenticationprovider

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.http.{HttpRequest, HttpStatus}
import io.micronaut.http.annotation.{Controller, Get}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.security.annotation.Secured
import io.micronaut.security.rules.SecurityRule
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import org.junit.jupiter.api.Assertions.{assertEquals, assertThrows}
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "ReactiveAuthenticationProviderTest")
@MicronautTest
class ReactiveAuthenticationProviderTest:

  @Test
  def authProvider(@Client("/") httpClient: HttpClient): Unit =
    val client = httpClient.toBlocking

    assertEquals("""{"message":"Hello World"}""", client.retrieve(createRequest("user", "password")))

    val ex = assertThrows(classOf[HttpClientResponseException], () => client.retrieve(createRequest("user", "wrong")))
    assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus)

  private def createRequest(userName: String, password: String): HttpRequest[?] =
    HttpRequest.GET[Any]("/messages").basicAuth(userName, password)

@Requires(property = "spec.name", value = "ReactiveAuthenticationProviderTest")
@Controller("/messages")
class HelloWorldController:

  @Secured(Array(SecurityRule.IS_AUTHENTICATED))
  @Get
  def index(): Map[String, Any] = Map("message" -> "Hello World")
