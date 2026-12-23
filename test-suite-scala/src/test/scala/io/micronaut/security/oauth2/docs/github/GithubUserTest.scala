package io.micronaut.security.oauth2.docs.github

import io.micronaut.serde.ObjectMapper
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

@MicronautTest(startApplication = false)
class GithubUserTest(objectMapper: ObjectMapper):

  @Test
  def readsAUserWithoutAPublicEmail(): Unit =
    val json = """{"login":"sherlock","id":1,"name":"Sherlock Holmes","email":null}"""
    assertEquals(GithubUser("sherlock", Some("Sherlock Holmes"), None), objectMapper.readValue(json, classOf[GithubUser]))
