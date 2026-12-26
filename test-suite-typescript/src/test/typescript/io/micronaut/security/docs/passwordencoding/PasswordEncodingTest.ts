import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest, HttpStatus, MediaType } from "java:io.micronaut.http";
import { Controller, Get, Produces } from "java:io.micronaut.http.annotation";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { TaskExecutors } from "java:io.micronaut.scheduling";
import { ExecuteOn } from "java:io.micronaut.scheduling.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { Authentication, UsernamePasswordCredentials } from "java:io.micronaut.security.authentication";
import { SecurityRule } from "java:io.micronaut.security.rules";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { failure } from "../failure";
import { PasswordAuthenticationProvider } from "./PasswordAuthenticationProvider";
import { UserStore } from "./UserStore";

@Requires({ property: "spec.name", value: "PasswordEncodingTest" })
@Secured(SecurityRule.IS_AUTHENTICATED)
@Controller("/whoami")
export class WhoAmIController {

    @Produces(MediaType.TEXT_PLAIN)
    @Get
    index(authentication: Authentication): string {
        return authentication.getName();
    }
}

@Property({ name: "spec.name", value: "PasswordEncodingTest" })
@MicronautTest
@ExecuteOn(TaskExecutors.BLOCKING)
export class PasswordEncodingTest {

    @Inject
    private userStore!: UserStore;

    @Inject
    private authenticationProvider!: PasswordAuthenticationProvider<unknown>;

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    authenticatesAgainstTheEncodedPassword(): void {
        this.userStore.register("sherlock", "elementary");
        Assertions.assertTrue(this.userStore.findEncodedPassword("sherlock")!.startsWith("$argon2id$v=19$"));

        const sherlock = this.authenticationProvider.authenticate(null, new UsernamePasswordCredentials("sherlock", "elementary"));
        Assertions.assertTrue(sherlock.isAuthenticated());

        const wrongPassword = this.authenticationProvider.authenticate(null, new UsernamePasswordCredentials("sherlock", "wrong"));
        const unknownUser = this.authenticationProvider.authenticate(null, new UsernamePasswordCredentials("watson", "elementary"));
        Assertions.assertFalse(wrongPassword.isAuthenticated());
        Assertions.assertFalse(unknownUser.isAuthenticated());
        Assertions.assertEquals(wrongPassword.getMessage().orElse(null), unknownUser.getMessage().orElse(null));
    }

    @Test
    async authenticatesRequests(): Promise<void> {
        this.userStore.register("mycroft", "diogenes");

        Assertions.assertEquals("mycroft",
            await this.client.retrieve(HttpRequest.GET("/whoami").basicAuth("mycroft", "diogenes")));
        for (const [username, password] of [["mycroft", "wrong"], ["watson", "diogenes"]]) {
            const e = await failure(this.client.retrieve(HttpRequest.GET("/whoami").basicAuth(username, password)));
            Assertions.assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
        }
    }
}
