import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest, HttpStatus } from "java:io.micronaut.http";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { HttpRequestAuthenticationProvider } from "java:io.micronaut.security.authentication.provider";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { List, Map as JavaMap } from "java:java.util";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { failure } from "../failure";

@Requires({ property: "spec.name", value: "docexpressions" })
@Singleton
export class AuthenticationProviderUserPassword<B> implements HttpRequestAuthenticationProvider.Required<B> {

    authenticate(requestContext: HttpRequest<B> | null, authRequest: AuthenticationRequest<string, string>): AuthenticationResponse {
        if (authRequest.getSecret() === "password") {
            switch (authRequest.getIdentity()) {
                case "sherlock":
                    return AuthenticationResponse.success("sherlock", List.of("ROLE_ADMIN"), JavaMap.of("email", "sherlock@micronaut.example"));
                case "moriarty":
                    return AuthenticationResponse.success("moriarty", List.of("ROLE_ADMIN"), JavaMap.of("email", "moriarty@micronaut.example"));
            }
        }
        return AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH);
    }
}

@Property({ name: "spec.name", value: "docexpressions" })
@MicronautTest
export class SecuredExpressionsTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async authenticatedByEmail(): Promise<void> {
        Assertions.assertEquals("sherlock is authenticated",
            await this.client.retrieve(HttpRequest.GET("/authenticated/email").basicAuth("sherlock", "password")));

        const moriarty = await failure(this.client.retrieve(HttpRequest.GET("/authenticated/email").basicAuth("moriarty", "password")));
        Assertions.assertEquals(HttpStatus.FORBIDDEN, moriarty.getStatus());

        const watson = await failure(this.client.retrieve(HttpRequest.GET("/authenticated/email").basicAuth("watson", "password")));
        Assertions.assertEquals(HttpStatus.UNAUTHORIZED, watson.getStatus());
    }
}
