package io.micronaut.security.docs.customauthentication

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.core.util.StringUtils
import io.micronaut.http.{HttpRequest, MediaType}
import io.micronaut.http.annotation.{Controller, Get, Produces}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.security.annotation.Secured
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.rules.SecurityRule
import io.micronaut.security.token.validator.TokenValidator
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Singleton
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.reactivestreams.Publisher
import reactor.core.publisher.Mono

@Property(name = "spec.name", value = "CustomAuthenticationTest")
@Property(name = "micronaut.security.reject-not-found", value = StringUtils.FALSE)
@MicronautTest
class CustomAuthenticationTest:

  @Test
  def customAuthentication(@Client("/") httpClient: HttpClient): Unit =
    val request = HttpRequest.GET[Any]("/custom-authentication")
      .accept(MediaType.TEXT_PLAIN)
      .bearerAuth("xxx")

    assertEquals("sherlock@micronaut.example", httpClient.toBlocking.retrieve(request))

@Requires(property = "spec.name", value = "CustomAuthenticationTest")
@Controller
class CustomAuthenticationController:

  // tag::method[]
  @Secured(Array(SecurityRule.IS_AUTHENTICATED))
  @Produces(Array(MediaType.TEXT_PLAIN))
  @Get("/custom-authentication")
  def index(authentication: AuthenticationWithEmail): String =
    authentication.email.getOrElse("unknown")
  // end::method[]

@Requires(property = "spec.name", value = "CustomAuthenticationTest")
@Singleton
class CustomAuthenticationProvider extends TokenValidator[HttpRequest[?]]:

  override def validateToken(token: String, request: HttpRequest[?]): Publisher[Authentication] =
    Mono.just(Authentication.build("sherlock", java.util.Map.of[String, Object]("email", "sherlock@micronaut.example")))
