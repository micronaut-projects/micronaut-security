package io.micronaut.docs.claimsaudience

import io.micronaut.context.annotation.Requires
import io.micronaut.security.token.claims.ClaimsAudienceProvider
import jakarta.inject.Singleton

@Requires(property = "spec.name", value = "claims-generation-docs")
// tag::clazz[]
@Singleton
class CustomClaimsAudienceProvider extends ClaimsAudienceProvider:

  override val audience: java.util.List[String] = java.util.List.of("https://api.example.com")
// end::clazz[]
