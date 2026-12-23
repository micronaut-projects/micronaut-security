package io.micronaut.security.docs.customauthentication

import io.micronaut.context.annotation.Requires
import io.micronaut.core.`type`.Argument
import io.micronaut.core.bind.ArgumentBinder.BindingResult
import io.micronaut.core.convert.ArgumentConversionContext
import io.micronaut.http.HttpRequest
import io.micronaut.http.bind.binders.TypedRequestArgumentBinder
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.filters.SecurityFilter
import jakarta.inject.Singleton

@Requires(property = "spec.name", value = "CustomAuthenticationTest")
@Singleton
class AuthenticationWithEmailArgumentBinder extends TypedRequestArgumentBinder[AuthenticationWithEmail]:

  override val argumentType: Argument[AuthenticationWithEmail] = Argument.of(classOf[AuthenticationWithEmail])

  override def bind(
    context: ArgumentConversionContext[AuthenticationWithEmail],
    source: HttpRequest[?]
  ): BindingResult[AuthenticationWithEmail] =
    if !source.getAttributes.contains(SecurityFilter.KEY) then BindingResult.unsatisfied()
    else
      val existing = source.getUserPrincipal(classOf[Authentication])
      if existing.isPresent then () => existing.map(AuthenticationWithEmail.of(_))
      else BindingResult.empty()
