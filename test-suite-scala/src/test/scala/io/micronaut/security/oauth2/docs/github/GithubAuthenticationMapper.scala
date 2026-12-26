package io.micronaut.security.oauth2.docs.github

// tag::clazz[]
import io.micronaut.context.annotation.Requires
import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.oauth2.endpoint.authorization.state.State
import io.micronaut.security.oauth2.endpoint.token.response.{OauthAuthenticationMapper, TokenResponse}
import jakarta.inject.{Named, Singleton}
import org.jspecify.annotations.Nullable
import org.reactivestreams.Publisher
import reactor.core.publisher.Flux

@Named("github") // <1>
// end::clazz[]
@Requires(property = "docs.classes")
// tag::clazz[]
@Singleton
class GithubAuthenticationMapper(apiClient: GithubApiClient) extends OauthAuthenticationMapper: // <2>

  override def createAuthenticationResponse(
    tokenResponse: TokenResponse,
    @Nullable state: State
  ): Publisher[AuthenticationResponse] = // <3>
    Flux.from(apiClient.getUser(s"token ${tokenResponse.getAccessToken}"))
      .map(user => AuthenticationResponse.success(user.login, java.util.List.of("ROLE_GITHUB"))) // <4>
// end::clazz[]
