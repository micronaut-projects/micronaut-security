import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest } from "java:io.micronaut.http";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { HttpRequestAuthenticationProvider } from "java:io.micronaut.security.authentication.provider";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { List } from "java:java.util";
import { Assertions, Test } from "java:org.junit.jupiter.api";

@Requires({ property: "spec.name", value: "AuthenticationParamTest" })
@Singleton
export class AuthenticationProviderUserPassword<B> implements HttpRequestAuthenticationProvider.Required<B> {

    authenticate(requestContext: HttpRequest<B> | null, authRequest: AuthenticationRequest<string, string>): AuthenticationResponse {
        return authRequest.getIdentity() === "user" && authRequest.getSecret() === "password"
            ? AuthenticationResponse.success("user", List.of("ROLE_USER"))
            : AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH);
    }
}

@Property({ name: "spec.name", value: "AuthenticationParamTest" })
@MicronautTest
export class AuthenticationParamTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async theLoggedInUserIsAParameterOfTheController(): Promise<void> {
        const anonymous = JSON.parse((await this.client.retrieve("/user/myinfo"))!);
        Assertions.assertFalse(anonymous.isLoggedIn);
        Assertions.assertFalse("username" in anonymous);

        const user = JSON.parse((await this.client.retrieve(HttpRequest.GET("/user/myinfo").basicAuth("user", "password")))!);
        Assertions.assertTrue(user.isLoggedIn);
        Assertions.assertEquals("user", user.username);
        Assertions.assertEquals("ROLE_USER", user.roles.join());
    }
}
