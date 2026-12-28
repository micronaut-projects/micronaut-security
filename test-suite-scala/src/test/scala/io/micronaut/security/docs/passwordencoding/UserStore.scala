package io.micronaut.security.docs.passwordencoding

import io.micronaut.context.annotation.Requires
import io.micronaut.security.password.PasswordEncoder
import jakarta.inject.Singleton

import scala.collection.concurrent.TrieMap

@Requires(property = "spec.name", value = "PasswordEncodingTest")
// tag::clazz[]
@Singleton
class UserStore(passwordEncoder: PasswordEncoder):

  private val encodedPasswords = TrieMap.empty[String, String]

  def register(username: String, rawPassword: String): Unit =
    encodedPasswords.put(username, passwordEncoder.encode(rawPassword)) // <1>

  def findEncodedPassword(username: String): Option[String] =
    encodedPasswords.get(username)
// end::clazz[]
