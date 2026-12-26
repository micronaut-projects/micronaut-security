package io.micronaut.security.docs.passwordencoding

import io.micronaut.context.annotation.Property
import io.micronaut.security.authentication.{AuthenticationResponse, UsernamePasswordCredentials}
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import org.junit.jupiter.api.Assertions.{assertEquals, assertFalse, assertTrue}
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "PasswordEncodingTest")
@MicronautTest(startApplication = false)
class PasswordEncodingTest(userStore: UserStore, authenticationProvider: PasswordAuthenticationProvider[Object]):

  @Test
  def authenticatesAgainstTheEncodedPassword(): Unit =
    userStore.register("sherlock", "elementary")

    assertTrue(userStore.findEncodedPassword("sherlock").exists(_.startsWith("$argon2id$v=19$")))
    assertTrue(authenticate("sherlock", "elementary").isAuthenticated)
    assertFalse(authenticate("sherlock", "wrong").isAuthenticated)
    assertFalse(authenticate("watson", "elementary").isAuthenticated)
    assertEquals(authenticate("sherlock", "wrong").getMessage, authenticate("watson", "elementary").getMessage)

  private def authenticate(username: String, password: String): AuthenticationResponse =
    authenticationProvider.authenticate(null, UsernamePasswordCredentials(username, password))
