//tag::imports[]
import { Controller, Get } from "java:io.micronaut.http.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { Authentication } from "java:io.micronaut.security.authentication";
//end::imports[]
import { Requires } from "java:io.micronaut.context.annotation";

@Requires({ property: "spec.name", value: "AuthenticationParamTest" })
//tag::clazz[]

@Controller("/user")
export class UserController {

    @Secured("isAnonymous()")
    @Get("/myinfo")
    myinfo(authentication: Authentication | null): Record<string, unknown> {
        if (authentication === null) {
            return { isLoggedIn: false };
        }
        return {
            isLoggedIn: true,
            username: authentication.getName(),
            roles: authentication.getRoles()
        };
    }
}
//end::clazz[]
