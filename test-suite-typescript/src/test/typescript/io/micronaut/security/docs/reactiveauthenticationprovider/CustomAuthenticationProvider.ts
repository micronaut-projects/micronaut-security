import { Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest } from "java:io.micronaut.http";
import { AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { HttpRequestReactiveAuthenticationProvider } from "java:io.micronaut.security.authentication.provider";
import { Singleton } from "java:jakarta.inject";

@Requires({ property: "spec.name", value: "ReactiveAuthenticationProviderTest" })
//tag::clazz[]
@Singleton
export class CustomAuthenticationProvider<B> implements HttpRequestReactiveAuthenticationProvider.Required<B> {

    async authenticate(requestContext: HttpRequest<B> | null,
        authRequest: AuthenticationRequest<string, string>): Promise<AuthenticationResponse> {
        return authRequest.getIdentity() === "user" && authRequest.getSecret() === "password"
            ? AuthenticationResponse.success("user")
            : AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH);
    }
}
//end::clazz[]
