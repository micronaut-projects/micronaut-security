package io.micronaut.security.docs.authenticationparam

// tag::imports[]
import io.micronaut.http.annotation.{Controller, Get}
import io.micronaut.security.annotation.Secured
import io.micronaut.security.authentication.Authentication
import org.jspecify.annotations.Nullable

// end::imports[]
import io.micronaut.context.annotation.Requires

@Requires(property = "spec.name", value = "AuthenticationParamTest")
// tag::clazz[]
@Controller("/user")
class UserController:

  @Secured(Array("isAnonymous()"))
  @Get("/myinfo")
  def myinfo(@Nullable authentication: Authentication): Map[String, Any] =
    Option(authentication) match
      case Some(user) => Map("isLoggedIn" -> true, "username" -> user.getName, "roles" -> user.getRoles)
      case None => Map("isLoggedIn" -> false)
// end::clazz[]
