import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest, HttpStatus, MediaType } from "java:io.micronaut.http";
import { Controller, Get, Produces } from "java:io.micronaut.http.annotation";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { Authentication } from "java:io.micronaut.security.authentication";
import { SecurityRule } from "java:io.micronaut.security.rules";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { failure } from "../failure";
import { SiteminderAuthenticationFetcher } from "./SiteminderAuthenticationFetcher";

@Requires({ property: "spec.name", value: "SiteminderAuthorizationTest" })
@Secured(SecurityRule.IS_AUTHENTICATED)
@Controller("/sm")
export class MyController {

    @Produces(MediaType.TEXT_PLAIN)
    @Get
    username(authentication: Authentication): string {
        return authentication.getName();
    }
}

@Property({ name: "spec.name", value: "SiteminderAuthorizationTest" })
@MicronautTest
export class SiteminderAuthorizationTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async theFetcherAuthenticatesTheUserOfTheHeader(): Promise<void> {
        const username = crypto.randomUUID();
        const request = HttpRequest.GET("/sm").header(SiteminderAuthenticationFetcher.SITEMINDER_USER_HEADER, username);

        Assertions.assertEquals(username, await this.client.retrieve(request));
    }

    @Test
    async aRequestWithoutTheHeaderIsNotAuthenticated(): Promise<void> {
        const e = await failure(this.client.retrieve("/sm"));
        Assertions.assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
    }
}
