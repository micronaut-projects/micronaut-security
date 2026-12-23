package io.micronaut.security.docs.fetchmetadata

import io.micronaut.context.annotation.Property
import io.micronaut.http.{HttpHeaders, HttpRequest, HttpStatus}
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.http.client.exceptions.HttpClientResponseException
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import org.junit.jupiter.api.Assertions.{assertEquals, assertThrows}
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "PublicResourceFetchMetadataRuleTest")
@MicronautTest
class PublicResourceFetchMetadataRuleTest:

  @Test
  def crossSiteSubresourceRequestsReachOnlyThePublicResource(@Client("/") httpClient: HttpClient): Unit =
    val client = httpClient.toBlocking

    assertEquals(HttpStatus.OK, client.exchange(crossSiteImage("/favicon.ico"), classOf[String]).getStatus)

    val exception = assertThrows(
      classOf[HttpClientResponseException],
      () => client.exchange(crossSiteImage("/account"), classOf[String])
    )
    assertEquals(HttpStatus.FORBIDDEN, exception.getStatus)

  private def crossSiteImage(path: String): HttpRequest[?] =
    HttpRequest.GET[Any](path)
      .header(HttpHeaders.SEC_FETCH_SITE, "cross-site")
      .header(HttpHeaders.SEC_FETCH_MODE, "no-cors")
      .header(HttpHeaders.SEC_FETCH_DEST, "image")
