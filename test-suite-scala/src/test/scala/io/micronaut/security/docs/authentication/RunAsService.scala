package io.micronaut.security.docs.authentication

import io.micronaut.context.annotation.Requires
import io.micronaut.security.annotation.RunAs
import io.micronaut.security.annotation.RunAs.Attribute
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.context.SecurityContextHolder
import jakarta.inject.Singleton

@Requires(property = "spec.name", value = "RunAsTest")
// tag::clazz[]
@RunAs(
  name = "aegon",
  roles = Array("TARGARYEN"),
  attributes = Array(
    new Attribute(key = "family_name", value = "Targaryen"),
    new Attribute(key = "given_name", value = "Aegon")
  )
)
@Singleton
class RunAsService:

  def changeAuth(): Authentication =
    SecurityContextHolder.getSecurityContext.getAuthentication
// end::clazz[]
