package io.micronaut.security.docs.siteminder

// tag::clazz[]
import io.micronaut.context.annotation.Requires
import io.micronaut.http.HttpRequest
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.filters.AuthenticationFetcher
import jakarta.inject.Singleton
import org.reactivestreams.Publisher
import reactor.core.publisher.Mono

// end::clazz[]
@Requires(property = "spec.name", value = "SiteminderAuthorizationTest")
// tag::clazz[]
@Singleton
class SiteminderAuthenticationFetcher extends AuthenticationFetcher[HttpRequest[?]]:

  override def fetchAuthentication(request: HttpRequest[?]): Publisher[Authentication] =
    Mono.create { emitter =>
      Option(request.getHeaders.get(SiteminderAuthenticationFetcher.SiteminderUserHeader)).filter(_.nonEmpty) match
        case Some(user) => emitter.success(Authentication.build(user, java.util.Set.of("ROLE_USER")))
        case None => emitter.success()
    }

object SiteminderAuthenticationFetcher:
  val SiteminderUserHeader = "SM_USER"
// end::clazz[]
