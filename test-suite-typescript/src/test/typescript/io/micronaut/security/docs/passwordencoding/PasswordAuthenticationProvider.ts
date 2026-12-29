import { Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest } from "java:io.micronaut.http";
import { TaskExecutors } from "java:io.micronaut.scheduling";
import { ExecuteOn } from "java:io.micronaut.scheduling.annotation";
import { AuthenticationFailureReason, AuthenticationRequest, AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { HttpRequestExecutorAuthenticationProvider } from "java:io.micronaut.security.authentication.provider";
import { PasswordEncoder } from "java:io.micronaut.security.password";
import { Singleton } from "java:jakarta.inject";
import { UserStore } from "./UserStore";

@Requires({ property: "spec.name", value: "PasswordEncodingTest" })
//tag::clazz[]
@Singleton
export class PasswordAuthenticationProvider<B> implements HttpRequestExecutorAuthenticationProvider.Required<B> {

    private readonly unknownUserPassword: string;

    constructor(private readonly userStore: UserStore, private readonly passwordEncoder: PasswordEncoder) {
        this.unknownUserPassword = passwordEncoder.encode(crypto.randomUUID()); // <1>
    }

    @ExecuteOn(TaskExecutors.BLOCKING)
    authenticate(requestContext: HttpRequest<B> | null,
                 authRequest: AuthenticationRequest<string, string>): AuthenticationResponse {
        const encodedPassword = this.userStore.findEncodedPassword(authRequest.getIdentity());
        const matches = this.passwordEncoder.matches(authRequest.getSecret(),
            encodedPassword !== null ? encodedPassword : this.unknownUserPassword); // <2>
        return encodedPassword !== null && matches
            ? AuthenticationResponse.success(authRequest.getIdentity())
            : AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH); // <3>
    }
}
//end::clazz[]
