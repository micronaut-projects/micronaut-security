import { Property, Replaces, Requires } from "java:io.micronaut.context.annotation";
import { TokenResponse } from "java:io.micronaut.security.oauth2.endpoint.token.response";
import { ObjectMapper } from "java:io.micronaut.serde";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { GithubApiClient } from "./GithubApiClient";
import { GithubAuthenticationMapper } from "./GithubAuthenticationMapper";
import { GithubUser } from "./GithubUser";

@Requires({ property: "docs.classes" })
@Replaces(GithubApiClient)
@Singleton
export class FakeGithubApiClient extends GithubApiClient {

    override async getUser(authorization: string): Promise<GithubUser> {
        return new GithubUser(authorization === "token XXX" ? "sherlock" : "nobody", null, null);
    }
}

@Property({ name: "docs.classes", value: "true" })
@MicronautTest({ startApplication: false })
export class GithubAuthenticationMapperTest {

    @Inject
    private mapper!: GithubAuthenticationMapper;

    @Inject
    private objectMapper!: ObjectMapper;

    @Test
    async theUserOfTheTokenIsAuthenticated(): Promise<void> {
        const { value: response } = await this.mapper.createAuthenticationResponse(new TokenResponse("XXX", "bearer"), null).next();

        const authentication = response.getAuthentication().get();
        Assertions.assertEquals("sherlock", authentication.getName());
        Assertions.assertEquals("ROLE_GITHUB", [...authentication.getRoles()].join());
    }

    @Test
    aUserIsReadFromJson(): void {
        const user = this.objectMapper.readValue('{"login":"sherlock","name":"Sherlock","email":null}', GithubUser)!;
        Assertions.assertEquals("sherlock", user.login);
        Assertions.assertEquals("Sherlock", user.name);
    }
}
