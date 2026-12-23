package io.micronaut.security.oauth2.docs.endpoint

// tag::imports[]
import io.micronaut.context.annotation.Requires
import io.micronaut.core.async.publisher.Publishers
import io.micronaut.http.{HttpRequest, HttpResponse, HttpStatus, MutableHttpResponse}
import io.micronaut.http.annotation.Filter
import io.micronaut.http.filter.{HttpServerFilter, ServerFilterChain}
import org.reactivestreams.Publisher

import scala.jdk.OptionConverters.*

// end::imports[]
@Requires(property = "oauth.csrf")
// tag::class[]
@Filter(Array("/oauth/login", "/oauth/login/*"))
class OAuthCsrfFilter extends HttpServerFilter:

  override def doFilter(request: HttpRequest[?], chain: ServerFilterChain): Publisher[MutableHttpResponse[?]] =
    val requestParameter = request.getParameters.get("_csrf")
    val cookieValue = request.getCookies.findCookie("_csrf").toScala.map(_.getValue)

    if cookieValue.exists(_ == requestParameter) then chain.proceed(request)
    else Publishers.just(HttpResponse.status(HttpStatus.FORBIDDEN))
// end::class[]
