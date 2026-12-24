//tag::clazz[]
import { Replaces } from "java:io.micronaut.context.annotation";
import { AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { State } from "java:io.micronaut.security.oauth2.endpoint.authorization.state";
import {
    DefaultOpenIdAuthenticationMapper, OpenIdAuthenticationMapper, OpenIdClaims, OpenIdTokenResponse
} from "java:io.micronaut.security.oauth2.endpoint.token.response";
import { Singleton } from "java:jakarta.inject";

@Singleton
@Replaces(DefaultOpenIdAuthenticationMapper)
export class GlobalOpenIdAuthenticationMapper implements OpenIdAuthenticationMapper {

    async *createAuthenticationResponse(providerName: string, tokenResponse: OpenIdTokenResponse,
                                        openIdClaims: OpenIdClaims, state: State | null): AsyncGenerator<AuthenticationResponse> {
        const subject = openIdClaims.getSubject();
        if (subject === null) {
            yield AuthenticationResponse.failure("The ID token has no subject");
            return;
        }
        yield AuthenticationResponse.success(`${providerName}:${subject}`);
    }
}
//end::clazz[]
