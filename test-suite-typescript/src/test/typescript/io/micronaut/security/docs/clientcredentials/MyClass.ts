import { Requires } from "java:io.micronaut.context.annotation";
import { ClientCredentialsClient } from "java:io.micronaut.security.oauth2.client.clientcredentials";
import { Named, Singleton } from "java:jakarta.inject";

@Requires({ property: "spec.name", value: "ClientCredentialsClientTest" })
@Singleton
export class MyClass {

//tag::constructor[]
    constructor(@Named("google") private readonly googleClientCredentialsClient: ClientCredentialsClient) {
    }
//end::constructor[]

    getGoogleClientCredentialsClient(): ClientCredentialsClient {
        return this.googleClientCredentialsClient;
    }
}
