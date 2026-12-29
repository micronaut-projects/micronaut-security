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
import { failure } from "../../failure";

@Requires({ property: "spec.name", value: "SecuredTest" })
@Singleton
export class AuthenticationProviderUserPassword<B> implements HttpRequestAuthenticationProvider.Required<B> {

    authenticate(requestContext: HttpRequest<B> | null, authRequest: AuthenticationRequest<string, string>): AuthenticationResponse {
        if (authRequest.getSecret() === "password") {
            switch (authRequest.getIdentity()) {
                case "user":
                    return AuthenticationResponse.success("user");
                case "admin":
                    return AuthenticationResponse.success("admin", List.of("ROLE_ADMIN"));
            }
        }
        return AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH);
    }
}

@Property({ name: "spec.name", value: "SecuredTest" })
@MicronautTest
export class SecuredTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async theAnonymousEndpointCanBeAccessedWithoutAuthentication(): Promise<void> {
        Assertions.assertEquals("You are anonymous", await this.client.retrieve("/example/anonymous"));
    }

    @Test
    async theAdminEndpointRequiresOneOfTheRoles(): Promise<void> {
        const anonymous = await failure(this.client.retrieve("/example/admin"));
        Assertions.assertEquals(HttpStatus.UNAUTHORIZED, anonymous.getStatus());

        const user = await failure(this.client.retrieve(HttpRequest.GET("/example/admin").basicAuth("user", "password")));
        Assertions.assertEquals(HttpStatus.FORBIDDEN, user.getStatus());

        Assertions.assertEquals("You have ROLE_ADMIN or ROLE_X roles",
            await this.client.retrieve(HttpRequest.GET("/example/admin").basicAuth("admin", "password")));
    }

    @Test
    async theAuthenticatedEndpointRequiresAnAuthenticatedUser(): Promise<void> {
        const anonymous = await failure(this.client.retrieve("/example/authenticated"));
        Assertions.assertEquals(HttpStatus.UNAUTHORIZED, anonymous.getStatus());

        Assertions.assertEquals("user is authenticated",
            await this.client.retrieve(HttpRequest.GET("/example/authenticated").basicAuth("user", "password")));
    }
}
