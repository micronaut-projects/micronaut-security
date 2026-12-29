import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest, HttpStatus } from "java:io.micronaut.http";
import { Controller, Get } from "java:io.micronaut.http.annotation";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { SecurityRule } from "java:io.micronaut.security.rules";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { failure } from "../failure";

@Requires({ property: "spec.name", value: "ReactiveAuthenticationProviderTest" })
@Controller("/messages")
export class HelloWorldController {

    @Secured(SecurityRule.IS_AUTHENTICATED)
    @Get
    index(): Record<string, string> {
        return { message: "Hello World" };
    }
}

@Property({ name: "spec.name", value: "ReactiveAuthenticationProviderTest" })
@MicronautTest
export class ReactiveAuthenticationProviderTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async theProviderAuthenticates(): Promise<void> {
        Assertions.assertEquals('{"message":"Hello World"}',
            await this.client.retrieve(HttpRequest.GET("/messages").basicAuth("user", "password")));

        const e = await failure(this.client.retrieve(HttpRequest.GET("/messages").basicAuth("user", "wrong")));
        Assertions.assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
    }
}
