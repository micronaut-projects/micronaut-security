package io.micronaut.security.docs.principalparam

// tag::imports[]
import io.micronaut.http.annotation.{Controller, Get}
import io.micronaut.security.annotation.Secured
import org.jspecify.annotations.Nullable

import java.security.Principal

// end::imports[]
import io.micronaut.context.annotation.Requires

@Requires(property = "spec.name", value = "PrincipalParamTest")
// tag::clazz[]
@Controller("/user")
class UserController:

  @Secured(Array("isAnonymous()"))
  @Get("/myinfo")
  def myinfo(@Nullable principal: Principal): Map[String, Any] =
    Option(principal) match
      case Some(user) => Map("isLoggedIn" -> true, "username" -> user.getName)
      case None => Map("isLoggedIn" -> false)
// end::clazz[]
