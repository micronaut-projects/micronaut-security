package io.micronaut.security.oauth2.docs.github

// tag::clazz[]
import io.micronaut.http.annotation.{Get, Header}
import io.micronaut.http.client.annotation.Client
import org.reactivestreams.Publisher

@Header(name = "User-Agent", value = "Micronaut")
@Client("https://api.github.com")
trait GithubApiClient:

  @Get("/user")
  def getUser(@Header("Authorization") authorization: String): Publisher[GithubUser]
// end::clazz[]
