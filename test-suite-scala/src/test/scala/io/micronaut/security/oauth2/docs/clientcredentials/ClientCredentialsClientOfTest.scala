package io.micronaut.security.oauth2.docs.clientcredentials

import io.micronaut.http.HttpRequest
import io.micronaut.http.client.HttpClient
import io.micronaut.security.oauth2.client.DefaultOpenIdProviderMetadata
import io.micronaut.security.oauth2.client.clientcredentials.ClientCredentialsClient
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration
import io.micronaut.security.oauth2.keycloak.docker.Keycloak
import org.junit.jupiter.api.{AfterAll, Test}
import org.junit.jupiter.api.Assertions.{assertEquals, assertNotNull}
import org.testcontainers.junit.jupiter.Testcontainers
import reactor.core.publisher.Mono

import java.net.URI
import scala.util.Using

@Testcontainers(disabledWithoutDocker = true)
class ClientCredentialsClientOfTest:

  @Test
  def itIsPossibleToCreateAClientCredentialsClientWithoutApplicationContext(): Unit =
    val issuer = Keycloak.getIssuer
    val clientId = Keycloak.CLIENT_ID
    val clientSecret = Keycloak.getClientSecret
    Using.resource(HttpClient.create(URI.create(issuer).toURL)) { httpClient =>
      val tokenUrl = findTokenUrl(httpClient, issuer)
      assertNotNull(tokenUrl)

      // tag::clientcredentialsof[]
      val clientCredentialsClient = ClientCredentialsClient.of(
        httpClient,
        OauthClientConfiguration.builder().name("test")
          .clientId(clientId)
          .clientSecret(clientSecret)
          .token(tokenUrl)
          .build()
      )
      // end::clientcredentialsof[]

      // Request a token
      val tokenResponse = Mono.from(clientCredentialsClient.requestToken()).block()
      assertNotNull(tokenResponse)
      assertNotNull(tokenResponse.getAccessToken)

      // Request a token again
      val newTokenResponse = Mono.from(clientCredentialsClient.requestToken()).block()
      assertNotNull(newTokenResponse)
      assertNotNull(newTokenResponse.getAccessToken)

      // Token is cached
      assertEquals(tokenResponse, newTokenResponse)
    }

  private def findTokenUrl(httpClient: HttpClient, issuer: String): String =
    httpClient.toBlocking
      .retrieve(HttpRequest.GET[Any](s"$issuer/.well-known/openid-configuration"), classOf[DefaultOpenIdProviderMetadata])
      .getTokenEndpoint

object ClientCredentialsClientOfTest:

  @AfterAll
  def cleanupSpec(): Unit = Keycloak.destroy()
