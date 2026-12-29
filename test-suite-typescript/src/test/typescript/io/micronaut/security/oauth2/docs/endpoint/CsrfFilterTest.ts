import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpHeaders, HttpRequest, HttpStatus } from "java:io.micronaut.http";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { Cookie } from "java:io.micronaut.http.cookie";
import { AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { State } from "java:io.micronaut.security.oauth2.endpoint.authorization.state";
import { OauthAuthenticationMapper, TokenResponse } from "java:io.micronaut.security.oauth2.endpoint.token.response";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Named, Singleton } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { failure } from "../../../docs/failure";

@Singleton
@Named("twitter")
@Requires({ property: "spec.name", value: "CsrfFilterTest" })
export class TwitterAuthenticationMapper implements OauthAuthenticationMapper {

    async *createAuthenticationResponse(tokenResponse: TokenResponse, state: State | null): AsyncGenerator<AuthenticationResponse> {
        yield AuthenticationResponse.success("twitterUser");
    }
}

@Property({ name: "spec.name", value: "CsrfFilterTest" })
@Property({ name: "oauth.csrf", value: "true" })
@Property({ name: "micronaut.http.client.follow-redirects", value: "false" })
@Property({ name: "micronaut.security.authentication", value: "cookie" })
@Property({ name: "micronaut.security.oauth2.clients.twitter.authorization.url", value: "https://twitter.com/authorize" })
@Property({ name: "micronaut.security.oauth2.clients.twitter.token.url", value: "https://twitter.com/token" })
@Property({ name: "micronaut.security.oauth2.clients.twitter.client-id", value: "myclient" })
@Property({ name: "micronaut.security.oauth2.clients.twitter.client-secret", value: "mysecret" })
@MicronautTest
export class CsrfFilterTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async aLoginWithoutTheTokenIsRefused(): Promise<void> {
        const withoutToken = await failure(this.client.exchange("/oauth/login/twitter"));
        Assertions.assertEquals(HttpStatus.FORBIDDEN, withoutToken.getStatus());

        const otherToken = await failure(this.client.exchange(
            HttpRequest.GET("/oauth/login/twitter?_csrf=other").cookie(Cookie.of("_csrf", "token"))));
        Assertions.assertEquals(HttpStatus.FORBIDDEN, otherToken.getStatus());
    }

    @Test
    async aLoginWithTheTokenIsSentToTheProvider(): Promise<void> {
        const response = await this.client.exchange(
            HttpRequest.GET("/oauth/login/twitter?_csrf=token").cookie(Cookie.of("_csrf", "token")));
        Assertions.assertEquals(HttpStatus.FOUND, response!.status());
        Assertions.assertTrue(response!.header(HttpHeaders.LOCATION)!.startsWith("https://twitter.com/authorize"));
    }
}
