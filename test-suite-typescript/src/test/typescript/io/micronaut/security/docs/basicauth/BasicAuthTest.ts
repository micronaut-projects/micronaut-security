import { HttpRequest } from "java:io.micronaut.http";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Assertions, Test } from "java:org.junit.jupiter.api";

@MicronautTest({ startApplication: false })
export class BasicAuthTest {

    @Test
    basicAuthSetsTheAuthorizationHeaderWithBasicBase64UsernameAndPassword(): void {
        // tag::basicAuth[]
        const request = HttpRequest.GET("/home").basicAuth("sherlock", "password");
        // end::basicAuth[]
        Assertions.assertEquals("Basic " + btoa("sherlock:password"), request.getHeaders().get("Authorization"));
    }
}
