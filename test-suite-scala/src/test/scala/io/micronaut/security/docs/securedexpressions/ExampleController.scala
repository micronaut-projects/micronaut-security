package io.micronaut.security.docs.securedexpressions

import io.micronaut.context.annotation.Requires
import io.micronaut.http.MediaType
import io.micronaut.http.annotation.{Controller, Get, Produces}
import io.micronaut.security.annotation.Secured

import java.security.Principal

@Requires(property = "spec.name", value = "docexpressions")
// tag::exampleControllerExpressions[]
@Controller("/authenticated")
class ExampleController:

  @Secured(Array("#{ user?.attributes?.get('email') == 'sherlock@micronaut.example' }"))
  @Produces(Array(MediaType.TEXT_PLAIN))
  @Get("/email")
  def authenticationByEmail(principal: Principal): String =
    s"${principal.getName} is authenticated"
// end::exampleControllerExpressions[]
