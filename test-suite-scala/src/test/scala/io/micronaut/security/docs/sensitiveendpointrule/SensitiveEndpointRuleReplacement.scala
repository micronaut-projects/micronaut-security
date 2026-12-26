package io.micronaut.security.docs.sensitiveendpointrule

// tag::imports[]
import io.micronaut.context.annotation.{Replaces, Requires}
import io.micronaut.http.HttpRequest
import io.micronaut.inject.ExecutableMethod
import io.micronaut.management.endpoint.EndpointSensitivityProcessor
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.rules.{SecurityRuleResult, SensitiveEndpointRule}
import jakarta.inject.Singleton
import org.reactivestreams.Publisher
import reactor.core.publisher.Mono

// end::imports[]
@Requires(property = "spec.name", value = "SensitiveEndpointRuleReplacementTest")
// tag::clazz[]
@Singleton
@Replaces(classOf[SensitiveEndpointRule])
class SensitiveEndpointRuleReplacement(endpointSensitivityProcessor: EndpointSensitivityProcessor)
  extends SensitiveEndpointRule(endpointSensitivityProcessor):

  override protected def checkSensitiveAuthenticated(
    request: HttpRequest[?],
    authentication: Authentication,
    method: ExecutableMethod[?, ?]
  ): Publisher[SecurityRuleResult] =
    Mono.just(SecurityRuleResult.ALLOWED)
// end::clazz[]
