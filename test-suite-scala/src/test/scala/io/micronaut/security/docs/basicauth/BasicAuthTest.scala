package io.micronaut.security.docs.basicauth

import io.micronaut.http.HttpRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

import java.nio.charset.StandardCharsets
import java.util.Base64

class BasicAuthTest:

  @Test
  def basicAuthSetsTheAuthorizationHeaderWithBasicBase64UsernameAndPassword(): Unit =
    // tag::basicAuth[]
    val request = HttpRequest.GET[Any]("/home").basicAuth("sherlock", "password")
    // end::basicAuth[]

    val encoded = Base64.getEncoder.encodeToString("sherlock:password".getBytes(StandardCharsets.UTF_8))
    assertEquals(s"Basic $encoded", request.getHeaders.get("Authorization"))
