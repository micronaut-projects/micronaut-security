package io.micronaut.security.docs.managementendpoints

// tag::imports[]
import io.micronaut.context.annotation.{Replaces, Requires}
import io.micronaut.http.HttpRequest
import io.micronaut.inject.ExecutableMethod
import io.micronaut.management.endpoint.EndpointSensitivityProcessor
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.rules.{SecurityRuleResult, SensitiveEndpointRule}
import io.micronaut.security.token.RolesFinder
import jakarta.inject.Singleton
import org.reactivestreams.Publisher
import reactor.core.publisher.Mono

// end::imports[]
@Requires(property = "spec.name", value = "LoggersTest")
// tag::clazz[]
@Replaces(classOf[SensitiveEndpointRule])
@Singleton
class SensitiveEndpointRuleReplacement(
  endpointSensitivityProcessor: EndpointSensitivityProcessor,
  rolesFinder: RolesFinder
) extends SensitiveEndpointRule(endpointSensitivityProcessor):

  override protected def checkSensitiveAuthenticated(
    request: HttpRequest[?],
    authentication: Authentication,
    method: ExecutableMethod[?, ?]
  ): Publisher[SecurityRuleResult] =
    if rolesFinder.hasAnyRequiredRoles(java.util.List.of("ROLE_SYSTEM"), authentication.getRoles) then
      Mono.just(SecurityRuleResult.ALLOWED)
    else
      Mono.just(SecurityRuleResult.REJECTED)
// end::clazz[]
