package io.micronaut.docs.claimsaudience

import io.micronaut.context.annotation.Property
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.token.Claims
import io.micronaut.security.token.claims.{ClaimsAudienceProvider, ClaimsGenerator}
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "claims-generation-docs")
@MicronautTest(startApplication = false)
class CustomClaimsAudienceProviderTest(claimsAudienceProvider: ClaimsAudienceProvider, claimsGenerator: ClaimsGenerator):

  @Test
  def customClaimsAudienceProviderSuppliesJwtAudienceClaim(): Unit =
    val claims = claimsGenerator.generateClaims(Authentication.build("sherlock"), 3600)

    assertEquals(java.util.List.of("https://api.example.com"), claimsAudienceProvider.audience())
    assertEquals(java.util.List.of("https://api.example.com"), claims.get(Claims.AUDIENCE))
