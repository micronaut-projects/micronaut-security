package io.micronaut.security.docs.securityrule.permitall

// tag::exampleControllerPlusImports[]
import io.micronaut.http.MediaType
import io.micronaut.http.annotation.{Controller, Get, Produces}
import jakarta.annotation.security.{PermitAll, RolesAllowed}

// end::exampleControllerPlusImports[]
import io.micronaut.context.annotation.Requires

@Requires(property = "spec.name", value = "PermitAllTest")
// tag::exampleControllerPlusImports[]
@Controller("/example")
class ExampleController:

  @Produces(Array(MediaType.TEXT_PLAIN))
  @Get("/admin")
  @RolesAllowed(Array("ROLE_ADMIN", "ROLE_X")) // <1>
  def withroles(): String = "You have ROLE_ADMIN or ROLE_X roles"

  @Produces(Array(MediaType.TEXT_PLAIN))
  @Get("/anonymous")
  @PermitAll // <2>
  def anonymous(): String = "You are anonymous"
// end::exampleControllerPlusImports[]
