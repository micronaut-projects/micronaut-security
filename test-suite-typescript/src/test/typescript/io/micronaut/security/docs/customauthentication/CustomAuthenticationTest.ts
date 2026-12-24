import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest, MediaType } from "java:io.micronaut.http";
import { Controller, Get, Produces } from "java:io.micronaut.http.annotation";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { AuthenticationRequest, AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { HttpRequestAuthenticationProvider } from "java:io.micronaut.security.authentication.provider";
import { SecurityRule } from "java:io.micronaut.security.rules";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { AuthenticationWithEmail } from "./AuthenticationWithEmail";

@Requires({ property: "spec.name", value: "CustomAuthenticationTest" })
@Controller
export class CustomAuthenticationController {

//tag::method[]
    @Secured(SecurityRule.IS_AUTHENTICATED)
    @Produces(MediaType.TEXT_PLAIN)
    @Get("/custom-authentication")
    index(authentication: AuthenticationWithEmail): string | null {
        return authentication.email;
    }
//end::method[]
}

@Requires({ property: "spec.name", value: "CustomAuthenticationTest" })
@Singleton
export class CustomAuthenticationProvider<B> implements HttpRequestAuthenticationProvider.Required<B> {

    authenticate(requestContext: HttpRequest<B> | null,
        authRequest: AuthenticationRequest<string, string>): AuthenticationResponse {
        return AuthenticationResponse.success(authRequest.getIdentity(), { email: "sherlock@micronaut.example" });
    }
}

@Property({ name: "spec.name", value: "CustomAuthenticationTest" })
@Property({ name: "micronaut.security.reject-not-found", value: "false" })
@MicronautTest
export class CustomAuthenticationTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async customAuthentication(): Promise<void> {
        const request = HttpRequest.GET("/custom-authentication")
            .accept(MediaType.TEXT_PLAIN)
            .basicAuth("sherlock", "password");
        Assertions.assertEquals("sherlock@micronaut.example", await this.client.retrieve(request));
    }
}
