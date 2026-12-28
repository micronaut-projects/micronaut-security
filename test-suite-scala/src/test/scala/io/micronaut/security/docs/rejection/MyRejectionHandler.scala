package io.micronaut.security.docs.rejection

// tag::clazz[]
import io.micronaut.context.annotation.{Replaces, Requires}
import io.micronaut.http.{HttpRequest, MutableHttpResponse}
import io.micronaut.http.server.exceptions.response.ErrorResponseProcessor
import io.micronaut.security.authentication.{AuthorizationException, DefaultAuthorizationExceptionHandler, WwwAuthenticateChallengeProvider}
import io.micronaut.security.config.{RedirectConfiguration, RedirectService}
import io.micronaut.security.errors.PriorToLoginPersistence
import jakarta.inject.Singleton
import org.jspecify.annotations.Nullable

// end::clazz[]
@Requires(property = "spec.name", value = "RejectionHandlerOverrideTest")
// tag::clazz[]
@Singleton
@Replaces(classOf[DefaultAuthorizationExceptionHandler])
class MyRejectionHandler(
  errorResponseProcessor: ErrorResponseProcessor[?],
  redirectConfiguration: RedirectConfiguration,
  redirectService: RedirectService,
  wwwAuthenticateChallengeProviders: java.util.List[WwwAuthenticateChallengeProvider[HttpRequest[?]]],
  @Nullable priorToLoginPersistence: PriorToLoginPersistence[?, ?]
) extends DefaultAuthorizationExceptionHandler(
  errorResponseProcessor,
  redirectConfiguration,
  redirectService,
  wwwAuthenticateChallengeProviders,
  priorToLoginPersistence
):

  override def handle(request: HttpRequest[?], exception: AuthorizationException): MutableHttpResponse[?] =
    // Let the DefaultAuthorizationExceptionHandler create the initial response
    // then add a header
    super.handle(request, exception).header("X-Reason", "Example Header")
// end::clazz[]
