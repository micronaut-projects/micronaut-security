package io.micronaut.security.docs.customauthentication

import io.micronaut.security.authentication.Authentication
import io.micronaut.serde.annotation.Serdeable

@Serdeable
case class AuthenticationWithEmail(username: String, email: Option[String])

object AuthenticationWithEmail:

  def of(authentication: Authentication): AuthenticationWithEmail =
    val email = Option(authentication.getAttributes.get("email")).map(_.toString)
    AuthenticationWithEmail(authentication.getName, email)
