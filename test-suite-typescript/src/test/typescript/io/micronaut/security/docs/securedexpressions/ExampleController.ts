import { Requires } from "java:io.micronaut.context.annotation";
import { MediaType } from "java:io.micronaut.http";
import { Controller, Get, Produces } from "java:io.micronaut.http.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { Principal } from "java:java.security";

@Requires({ property: "spec.name", value: "docexpressions" })
//tag::exampleControllerExpressions[]
@Controller("/authenticated")
export class ExampleController {

    @Secured("#{ user?.attributes?.get('email') == 'sherlock@micronaut.example' }")
    @Produces(MediaType.TEXT_PLAIN)
    @Get("/email")
    authenticationByEmail(principal: Principal): string {
        return principal.getName() + " is authenticated";
    }
}
//end::exampleControllerExpressions[]
