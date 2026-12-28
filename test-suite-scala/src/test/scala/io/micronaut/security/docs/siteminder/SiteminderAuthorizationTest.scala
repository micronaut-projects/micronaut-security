package io.micronaut.security.docs.siteminder

import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.http.{HttpRequest, MediaType}
import io.micronaut.http.annotation.{Controller, Get, Produces}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.security.annotation.Secured
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.rules.SecurityRule
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

import java.util.UUID

@Property(name = "spec.name", value = "SiteminderAuthorizationTest")
@MicronautTest
class SiteminderAuthorizationTest:

  @Test
  def customSiteMinderAuthenticationFetcher(@Client("/") httpClient: HttpClient): Unit =
    val username = UUID.randomUUID().toString
    val request = HttpRequest.GET[Any]("/sm").header(SiteminderAuthenticationFetcher.SiteminderUserHeader, username)

    assertEquals(username, httpClient.toBlocking.retrieve(request))

@Requires(property = "spec.name", value = "SiteminderAuthorizationTest")
@Secured(Array(SecurityRule.IS_AUTHENTICATED))
@Controller("/sm")
class MyController:

  @Produces(Array(MediaType.TEXT_PLAIN))
  @Get
  def username(authentication: Authentication): String = authentication.getName
