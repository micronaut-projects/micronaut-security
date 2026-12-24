//tag::clazz[]
import { AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { State } from "java:io.micronaut.security.oauth2.endpoint.authorization.state";
import { OpenIdAuthenticationMapper, OpenIdClaims, OpenIdTokenResponse } from "java:io.micronaut.security.oauth2.endpoint.token.response";
import { Named, Singleton } from "java:jakarta.inject";

@Singleton
@Named("okta") // <1>
export class OktaAuthenticationMapper implements OpenIdAuthenticationMapper {

    async *createAuthenticationResponse(providerName: string, // <2>
                                        tokenResponse: OpenIdTokenResponse, // <3>
                                        openIdClaims: OpenIdClaims, // <4>
                                        state: State | null): AsyncGenerator<AuthenticationResponse> { // <5>
        const subject = openIdClaims.getSubject();
        if (subject === null) {
            yield AuthenticationResponse.failure("The ID token has no subject");
            return;
        }
        yield AuthenticationResponse.success(`${providerName}:${subject}`); // <6>
    }
}
//end::clazz[]
