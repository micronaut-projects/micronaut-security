package io.micronaut.security.oauth2.docs.github

// tag::clazz[]
import io.micronaut.serde.annotation.Serdeable
import tools.jackson.databind.PropertyNamingStrategies
import tools.jackson.databind.annotation.JsonNaming

@Serdeable
@JsonNaming(classOf[PropertyNamingStrategies.SnakeCaseStrategy])
case class GithubUser(login: String, name: Option[String], email: Option[String])
// end::clazz[]
