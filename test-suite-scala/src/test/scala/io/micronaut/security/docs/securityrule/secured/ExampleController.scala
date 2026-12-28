package io.micronaut.security.docs.securityrule.secured

// tag::exampleControllerPlusImports[]
import io.micronaut.http.MediaType
import io.micronaut.http.annotation.{Controller, Get, Produces}
import io.micronaut.security.annotation.Secured
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.rules.SecurityRule

// end::exampleControllerPlusImports[]
import io.micronaut.context.annotation.Requires

@Requires(property = "spec.name", value = "SecuredTest")
// tag::exampleControllerPlusImports[]
@Controller("/example")
@Secured(Array(SecurityRule.IS_AUTHENTICATED)) // <1>
class ExampleController:

  @Produces(Array(MediaType.TEXT_PLAIN))
  @Get("/admin")
  @Secured(Array("ROLE_ADMIN", "ROLE_X")) // <2>
  def withroles(): String = "You have ROLE_ADMIN or ROLE_X roles"

  @Produces(Array(MediaType.TEXT_PLAIN))
  @Get("/anonymous")
  @Secured(Array(SecurityRule.IS_ANONYMOUS)) // <3>
  def anonymous(): String = "You are anonymous"

  @Produces(Array(MediaType.TEXT_PLAIN))
  @Get("/authenticated") // <1>
  def authenticated(authentication: Authentication): String =
    s"${authentication.getName} is authenticated"
// end::exampleControllerPlusImports[]
