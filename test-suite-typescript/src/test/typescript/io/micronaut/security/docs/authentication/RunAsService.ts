import { Requires } from "java:io.micronaut.context.annotation";
import { RunAs } from "java:io.micronaut.security.annotation";
import { Authentication } from "java:io.micronaut.security.authentication";
import { SecurityContextHolder } from "java:io.micronaut.security.context";
import { Singleton } from "java:jakarta.inject";

@Requires({ property: "spec.name", value: "RunAsTest" })
//tag::clazz[]
@RunAs({
    name: "aegon",
    roles: ["TARGARYEN"],
    attributes: [
        RunAs.Attribute({ key: "family_name", value: "Targaryen" }),
        RunAs.Attribute({ key: "given_name", value: "Aegon" })
    ]
})
@Singleton
export class RunAsService {

    changeAuth(): Authentication | null {
        return SecurityContextHolder.getSecurityContext().getAuthentication();
    }
}
//end::clazz[]
