import { Property, Requires } from "java:io.micronaut.context.annotation";
import { Argument } from "java:io.micronaut.core.type";
import { HttpRequest, HttpStatus } from "java:io.micronaut.http";
import { Controller, Get } from "java:io.micronaut.http.annotation";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import {
    AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse, UsernamePasswordCredentials
} from "java:io.micronaut.security.authentication";
import { HttpRequestAuthenticationProvider } from "java:io.micronaut.security.authentication.provider";
import { SecurityRule } from "java:io.micronaut.security.rules";
import { BearerAccessRefreshToken } from "java:io.micronaut.security.token.render";
import { Serdeable } from "java:io.micronaut.serde.annotation";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";

@Serdeable
export class Book {
    constructor(public isbn: string, public name: string) {
    }
}

@Requires({ property: "spec.name", value: "BearerAuthTest" })
@Secured(SecurityRule.IS_AUTHENTICATED)
@Controller("/api")
export class GatewayController {

    @Get("/gateway")
    findAll(): Book[] {
        return [new Book("1491950358", "Building Microservices"), new Book("1680502395", "Release It!")];
    }
}

@Requires({ property: "spec.name", value: "BearerAuthTest" })
@Singleton
export class AuthenticationProviderUserPassword<B> implements HttpRequestAuthenticationProvider.Required<B> {

    authenticate(requestContext: HttpRequest<B> | null, authRequest: AuthenticationRequest<string, string>): AuthenticationResponse {
        return authRequest.getIdentity() === "sherlock" && authRequest.getSecret() === "password"
            ? AuthenticationResponse.success("sherlock")
            : AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH);
    }
}

@Property({ name: "spec.name", value: "BearerAuthTest" })
@Property({ name: "micronaut.security.authentication", value: "bearer" })
@Property({ name: "micronaut.security.token.jwt.signatures.secret.generator.secret", value: "pleaseChangeThisSecretForANewOne" })
@MicronautTest
export class BearerAuthTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async bearerAuthSetsTheAuthorizationHeaderWithTheBearerToken(): Promise<void> {
        const client = this.client;
        const credentials = new UsernamePasswordCredentials("sherlock", "password");
        const rsp = await client.exchange(HttpRequest.POST("/login", credentials), BearerAccessRefreshToken);
        Assertions.assertEquals(HttpStatus.OK, rsp!.status());

        // tag::bearerAuth[]
        const accessToken = rsp!.body()!.getAccessToken();
        const books = await client.retrieve(HttpRequest.GET("/api/gateway")
            .bearerAuth(accessToken), Argument.listOf(Book));
        // end::bearerAuth[]
        Assertions.assertEquals("Building Microservices,Release It!", [...books!].map(book => book.name).join());
    }
}
