package io.micronaut.security.oauth2.docs.openid

import com.nimbusds.jwt.JWTClaimsSet
import io.micronaut.security.oauth2.endpoint.token.response.{JWTOpenIdClaims, OpenIdAuthenticationMapper, OpenIdTokenResponse}
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import reactor.core.publisher.Mono

class OpenIdAuthenticationMapperTest:

  @Test
  def testTheUsernameIdentifiesTheUserOfTheProvider(): Unit =
    assertEquals("google:123", username(GlobalOpenIdAuthenticationMapper(), "google"))
    assertEquals("okta:123", username(OktaAuthenticationMapper(), "okta"))

  private def username(mapper: OpenIdAuthenticationMapper, provider: String): String =
    val claims = JWTOpenIdClaims(JWTClaimsSet.Builder().subject("123").build())
    val response = Mono.from(mapper.createAuthenticationResponse(provider, OpenIdTokenResponse(), claims, null)).block()
    response.getAuthentication.orElseThrow().getName
