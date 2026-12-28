package io.micronaut.security.docs.authentication

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.core.`type`.Argument
import io.micronaut.http.HttpRequest
import io.micronaut.http.annotation.{Controller, Get}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.security.annotation.Secured
import io.micronaut.security.authentication.{Authentication, AuthenticationRequest, AuthenticationResponse, ClientAuthentication}
import io.micronaut.security.authentication.provider.HttpRequestAuthenticationProvider
import io.micronaut.security.context.SecurityContextHolder
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Singleton
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

import scala.jdk.CollectionConverters.*

@Property(name = "spec.name", value = "RunAsTest")
@MicronautTest
class RunAsTest:

  @Test
  def verifyYouCanUseTheRunAsAnnotationToChangeTheSecurityContextHolderForTheScopeOfAClass(@Client("/") httpClient: HttpClient): Unit =
    val authentications = httpClient.toBlocking.retrieve(
      HttpRequest.GET[Any]("/runAs").basicAuth("john", "ilikedaenerys"),
      Argument.listOf(classOf[ClientAuthentication])
    )

    val runAs = authentications.get(0)
    assertEquals("aegon", runAs.getName)
    assertEquals(List("ROLE_STARK", "TARGARYEN"), runAs.getRoles.asScala.toList)
    assertEquals(
      java.util.Map.of("family_name", "Targaryen", "given_name", "Aegon", "roles", java.util.List.of("ROLE_STARK", "TARGARYEN")),
      runAs.getAttributes
    )

    val original = authentications.get(1)
    assertEquals("john", original.getName)
    assertEquals(List("ROLE_STARK"), original.getRoles.asScala.toList)
    assertEquals(
      java.util.Map.of("family_name", "Snow", "given_name", "John", "roles", java.util.List.of("ROLE_STARK")),
      original.getAttributes
    )

@Requires(property = "spec.name", value = "RunAsTest")
@Singleton
class RunAsProvider[B] extends HttpRequestAuthenticationProvider[B]:

  override def authenticate(requestContext: HttpRequest[B], authRequest: AuthenticationRequest[String, String]): AuthenticationResponse =
    AuthenticationResponse.success(
      "john",
      java.util.List.of("ROLE_STARK"),
      java.util.Map.of[String, Object]("family_name", "Snow", "given_name", "John")
    )

@Requires(property = "spec.name", value = "RunAsTest")
@Controller("/runAs")
class RunAsController(runAsService: RunAsService, authService: AuthService):

  @Secured(Array("ROLE_STARK"))
  @Get
  def index(authentication: Authentication): java.util.List[Authentication] =
    java.util.List.of(runAsService.changeAuth(), authService.auth())

@Requires(property = "spec.name", value = "RunAsTest")
@Singleton
class AuthService:

  def auth(): Authentication = SecurityContextHolder.getSecurityContext.getAuthentication
