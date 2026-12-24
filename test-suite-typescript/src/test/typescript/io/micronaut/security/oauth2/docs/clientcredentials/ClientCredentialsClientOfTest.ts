import { Property, Requires } from "java:io.micronaut.context.annotation";
import { OneObject } from "java:io.micronaut.context.typescript";
import { HttpRequest, MediaType } from "java:io.micronaut.http";
import { Consumes, Controller, Post } from "java:io.micronaut.http.annotation";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { EmbeddedServer } from "java:io.micronaut.runtime.server";
import { Secured } from "java:io.micronaut.security.annotation";
import { SecurityRule } from "java:io.micronaut.security.rules";
import { ClientCredentialsClient } from "java:io.micronaut.security.oauth2.client.clientcredentials";
import { OauthClientConfiguration } from "java:io.micronaut.security.oauth2.configuration";
import { TokenResponse } from "java:io.micronaut.security.oauth2.endpoint.token.response";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";

// an authorization server that gives every request another token
@Requires({ property: "spec.name", value: "ClientCredentialsClientOfTest" })
@Secured(SecurityRule.IS_ANONYMOUS)
@Controller("/token")
@OneObject
export class TokenController {

    private issued = 0;

    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Post
    token(request: HttpRequest<any>): Record<string, unknown> {
        this.issued++;
        return { access_token: "token" + this.issued, token_type: "bearer", expires_in: 3600 };
    }
}

@Property({ name: "spec.name", value: "ClientCredentialsClientOfTest" })
@MicronautTest
export class ClientCredentialsClientOfTest {

    @Inject
    @Client("/")
    private httpClient!: HttpClient;

    @Inject
    private server!: EmbeddedServer;

    @Test
    async aClientCredentialsClientIsCreatedFromAnHttpClient(): Promise<void> {
        const httpClient = this.httpClient;
        const tokenUrl = this.server.getURL() + "/token";
        const clientId = "XXX";
        const clientSecret = "YYY";
//tag::clientcredentialsof[]
        const clientCredentialsClient = ClientCredentialsClient.of(httpClient,
            OauthClientConfiguration.builder().name("test")
                .clientId(clientId)
                .clientSecret(clientSecret)
                .token(tokenUrl)
                .build());
//end::clientcredentialsof[]
        Assertions.assertEquals("token1", (await this.requestToken(clientCredentialsClient)).getAccessToken());
        // the token is cached
        Assertions.assertEquals("token1", (await this.requestToken(clientCredentialsClient)).getAccessToken());
    }

    private async requestToken(client: ClientCredentialsClient): Promise<TokenResponse> {
        for await (const token of client.requestToken()) {
            return token;
        }
        return Assertions.fail("no token");
    }
}
