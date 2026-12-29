import { Property, Requires } from "java:io.micronaut.context.annotation";
import { Controller, Get } from "java:io.micronaut.http.annotation";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { SecurityRule } from "java:io.micronaut.security.rules";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { failure } from "../failure";

@Requires({ property: "spec.name", value: "RejectionHandlerOverrideTest" })
@Secured(SecurityRule.IS_AUTHENTICATED)
@Controller("/rejection-handler")
export class SecuredResource {

    @Get
    foo(): string {
        return "";
    }
}

@Property({ name: "spec.name", value: "RejectionHandlerOverrideTest" })
@MicronautTest
export class RejectionHandlerOverrideTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async theRejectionHandlerCanBeOverridden(): Promise<void> {
        const e = await failure(this.client.exchange("/rejection-handler"));
        Assertions.assertEquals("Example Header", e.getResponse().header("X-Reason"));
    }
}
