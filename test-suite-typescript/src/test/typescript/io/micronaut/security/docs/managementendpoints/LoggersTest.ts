import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest, HttpStatus } from "java:io.micronaut.http";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { HttpRequestAuthenticationProvider } from "java:io.micronaut.security.authentication.provider";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { List } from "java:java.util";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { failure } from "../failure";

@Requires({ property: "spec.name", value: "LoggersTest" })
@Singleton
export class AuthenticationProviderUserPassword<B> implements HttpRequestAuthenticationProvider.Required<B> {

    authenticate(requestContext: HttpRequest<B> | null, authRequest: AuthenticationRequest<string, string>): AuthenticationResponse {
        if (authRequest.getSecret() === "password") {
            switch (authRequest.getIdentity()) {
                case "user":
                    return AuthenticationResponse.success("user");
                case "system":
                    return AuthenticationResponse.success("system", List.of("ROLE_SYSTEM"));
            }
        }
        return AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH);
    }
}

@Property({ name: "endpoints.health.sensitive", value: "false" })
@Property({ name: "endpoints.health.enabled", value: "true" })
@Property({ name: "endpoints.loggers.sensitive", value: "true" })
@Property({ name: "endpoints.loggers.enabled", value: "true" })
@Property({ name: "micronaut.security.oauth2.enabled", value: "false" })
@Property({ name: "spec.name", value: "LoggersTest" })
@MicronautTest
export class LoggersTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async theHealthEndpointIsNotSecured(): Promise<void> {
        const response = await this.client.exchange("/health");
        Assertions.assertEquals(HttpStatus.OK, response!.status());
    }

    @Test
    async theLoggersEndpointIsSecured(): Promise<void> {
        const e = await failure(this.client.exchange("/loggers"));
        Assertions.assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
    }

    @Test
    async theLoggersEndpointIsAccessibleForUsersWithTheRole(): Promise<void> {
        const loggers = JSON.parse((await this.client.retrieve(HttpRequest.GET("/loggers").basicAuth("system", "password")))!);
        Assertions.assertTrue("levels" in loggers);
        Assertions.assertTrue("loggers" in loggers);
    }

    @Test
    async theLoggersEndpointIsNotAccessibleForUsersWithoutTheRole(): Promise<void> {
        const e = await failure(this.client.exchange(HttpRequest.GET("/loggers").basicAuth("user", "password")));
        Assertions.assertEquals(HttpStatus.FORBIDDEN, e.getStatus());
    }
}
