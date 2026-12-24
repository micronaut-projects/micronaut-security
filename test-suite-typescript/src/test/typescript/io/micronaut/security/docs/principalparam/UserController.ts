//tag::imports[]
import { Controller, Get } from "java:io.micronaut.http.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { Principal } from "java:java.security";
//end::imports[]
import { Requires } from "java:io.micronaut.context.annotation";

@Requires({ property: "spec.name", value: "PrincipalParamTest" })
//tag::clazz[]

@Controller("/user")
export class UserController {

    @Secured("isAnonymous()")
    @Get("/myinfo")
    myinfo(principal: Principal | null): Record<string, unknown> {
        if (principal === null) {
            return { isLoggedIn: false };
        }
        return { isLoggedIn: true, username: principal.getName() };
    }
}
//end::clazz[]
