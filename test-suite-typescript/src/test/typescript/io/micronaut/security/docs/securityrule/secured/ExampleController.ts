//tag::exampleControllerPlusImports[]
import { MediaType } from "java:io.micronaut.http";
import { Controller, Get, Produces } from "java:io.micronaut.http.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { Authentication } from "java:io.micronaut.security.authentication";
import { SecurityRule } from "java:io.micronaut.security.rules";
//end::exampleControllerPlusImports[]
import { Requires } from "java:io.micronaut.context.annotation";

@Requires({ property: "spec.name", value: "SecuredTest" })
//tag::exampleControllerPlusImports[]

@Controller("/example")
@Secured(SecurityRule.IS_AUTHENTICATED) // <1>
export class ExampleController {

    @Produces(MediaType.TEXT_PLAIN)
    @Get("/admin")
    @Secured(["ROLE_ADMIN", "ROLE_X"]) // <2>
    withroles(): string {
        return "You have ROLE_ADMIN or ROLE_X roles";
    }

    @Produces(MediaType.TEXT_PLAIN)
    @Get("/anonymous")
    @Secured(SecurityRule.IS_ANONYMOUS) // <3>
    anonymous(): string {
        return "You are anonymous";
    }

    @Produces(MediaType.TEXT_PLAIN)
    @Get("/authenticated") // <1>
    authenticated(authentication: Authentication): string {
        return authentication.getName() + " is authenticated";
    }
}
//end::exampleControllerPlusImports[]
