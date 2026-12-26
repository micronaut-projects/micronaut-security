package io.micronaut.security.docs.fetchmetadata

import io.micronaut.context.annotation.Requires
// tag::imports[]
import io.micronaut.core.order.Ordered
import io.micronaut.http.{HttpRequest, SecFetch}
import io.micronaut.security.fetchmetadata.{FetchMetadataRuleResult, HttpRequestFetchMetadataRule}
import jakarta.inject.Singleton
import org.jspecify.annotations.Nullable

// end::imports[]
@Requires(property = "spec.name", value = "PublicResourceFetchMetadataRuleTest")
// tag::clazz[]
@Singleton
class PublicResourceFetchMetadataRule extends HttpRequestFetchMetadataRule:

  override def check(request: HttpRequest[?], @Nullable secFetch: SecFetch): FetchMetadataRuleResult =
    if request.getPath == "/favicon.ico" then FetchMetadataRuleResult.ALLOWED
    else FetchMetadataRuleResult.UNKNOWN

  override def getOrder: Int = Ordered.HIGHEST_PRECEDENCE
// end::clazz[]
