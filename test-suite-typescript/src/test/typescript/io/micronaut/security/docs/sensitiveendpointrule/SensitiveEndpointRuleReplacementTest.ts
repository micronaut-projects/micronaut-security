import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest, HttpStatus } from "java:io.micronaut.http";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { HttpRequestAuthenticationProvider } from "java:io.micronaut.security.authentication.provider";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { failure } from "../failure";

@Requires({ property: "spec.name", value: "SensitiveEndpointRuleReplacementTest" })
@Singleton
export class AuthenticationProviderUserPassword<B> implements HttpRequestAuthenticationProvider.Required<B> {

    authenticate(requestContext: HttpRequest<B> | null, authRequest: AuthenticationRequest<string, string>): AuthenticationResponse {
        if (authRequest.getSecret() === "password") {
            switch (authRequest.getIdentity()) {
                case "user":
                    return AuthenticationResponse.success("user");
            }
        }
        return AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH);
    }
}

@Property({ name: "micronaut.security.oauth2.enabled", value: "false" })
@Property({ name: "endpoints.beans.enabled", value: "true" })
@Property({ name: "endpoints.beans.sensitive", value: "true" })
@Property({ name: "spec.name", value: "SensitiveEndpointRuleReplacementTest" })
@MicronautTest
export class SensitiveEndpointRuleReplacementTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async aSensitiveEndpointIsAccessibleForAnAuthenticatedUser(): Promise<void> {
        const e = await failure(this.client.exchange("/beans"));
        Assertions.assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());

        const response = await this.client.exchange(HttpRequest.GET("/beans").basicAuth("user", "password"));
        Assertions.assertEquals(HttpStatus.OK, response!.status());
    }
}
