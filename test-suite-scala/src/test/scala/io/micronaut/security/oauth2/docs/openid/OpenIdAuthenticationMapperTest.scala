package io.micronaut.security.oauth2.docs.openid

import com.nimbusds.jwt.JWTClaimsSet
import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.oauth2.endpoint.token.response.{JWTOpenIdClaims, OpenIdAuthenticationMapper, OpenIdTokenResponse}
import org.junit.jupiter.api.Assertions.{assertEquals, assertFalse}
import org.junit.jupiter.api.Test
import reactor.core.publisher.Mono

class OpenIdAuthenticationMapperTest:

  @Test
  def testTheUsernameIdentifiesTheUserOfTheProvider(): Unit =
    assertEquals("google:123", username(GlobalOpenIdAuthenticationMapper(), "google"))
    assertEquals("okta:123", username(OktaAuthenticationMapper(), "okta"))

  @Test
  def testATokenWithoutASubjectFailsAuthentication(): Unit =
    val claims = JWTClaimsSet.Builder().build()
    for response <- Seq(
        authenticate(GlobalOpenIdAuthenticationMapper(), "google", claims),
        authenticate(OktaAuthenticationMapper(), "okta", claims)
      )
    do
      assertFalse(response.isAuthenticated)
      assertEquals("The ID token has no subject", response.getMessage.orElseThrow())

  private def username(mapper: OpenIdAuthenticationMapper, provider: String): String =
    authenticate(mapper, provider, JWTClaimsSet.Builder().subject("123").build()).getAuthentication.orElseThrow().getName

  private def authenticate(mapper: OpenIdAuthenticationMapper, provider: String, claims: JWTClaimsSet): AuthenticationResponse =
    Mono.from(mapper.createAuthenticationResponse(provider, OpenIdTokenResponse(), JWTOpenIdClaims(claims), null)).block()
