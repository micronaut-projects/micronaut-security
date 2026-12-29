//tag::exampleControllerPlusImports[]
import { MediaType } from "java:io.micronaut.http";
import { Controller, Get, Produces } from "java:io.micronaut.http.annotation";
import { PermitAll, RolesAllowed } from "java:jakarta.annotation.security";
//end::exampleControllerPlusImports[]
import { Requires } from "java:io.micronaut.context.annotation";

@Requires({ property: "spec.name", value: "PermitAllTest" })
//tag::exampleControllerPlusImports[]

@Controller("/example")
export class ExampleController {

    @Produces(MediaType.TEXT_PLAIN)
    @Get("/admin")
    @RolesAllowed(["ROLE_ADMIN", "ROLE_X"]) // <1>
    withroles(): string {
        return "You have ROLE_ADMIN or ROLE_X roles";
    }

    @Produces(MediaType.TEXT_PLAIN)
    @Get("/anonymous")
    @PermitAll // <2>
    anonymous(): string {
        return "You are anonymous";
    }
}
//end::exampleControllerPlusImports[]
