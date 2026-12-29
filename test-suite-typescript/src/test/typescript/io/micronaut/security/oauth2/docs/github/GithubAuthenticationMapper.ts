//tag::clazz[]
import { Requires } from "java:io.micronaut.context.annotation";
import { AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { State } from "java:io.micronaut.security.oauth2.endpoint.authorization.state";
import { OauthAuthenticationMapper, TokenResponse } from "java:io.micronaut.security.oauth2.endpoint.token.response";
import { Named, Singleton } from "java:jakarta.inject";
import { List } from "java:java.util";
import { GithubApiClient } from "./GithubApiClient";

@Named("github") // <1>
//end::clazz[]
@Requires({ property: "docs.classes" })
//tag::clazz[]
@Singleton
export class GithubAuthenticationMapper implements OauthAuthenticationMapper {

    constructor(private readonly apiClient: GithubApiClient) { // <2>
    }

    async *createAuthenticationResponse(tokenResponse: TokenResponse, state: State | null): AsyncGenerator<AuthenticationResponse> { // <3>
        const user = await this.apiClient.getUser("token " + tokenResponse.getAccessToken());
        yield AuthenticationResponse.success(user.login, List.of("ROLE_GITHUB")); // <4>
    }
}
//end::clazz[]
