//tag::clazz[]
import { Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest } from "java:io.micronaut.http";
import { Authentication } from "java:io.micronaut.security.authentication";
import { AuthenticationFetcher } from "java:io.micronaut.security.filters";
import { Singleton } from "java:jakarta.inject";
import { List } from "java:java.util";

//end::clazz[]
@Requires({ property: "spec.name", value: "SiteminderAuthorizationTest" })
//tag::clazz[]
@Singleton
export class SiteminderAuthenticationFetcher implements AuthenticationFetcher.Required<HttpRequest<any>> {

    static readonly SITEMINDER_USER_HEADER = "SM_USER";

    async fetchAuthentication(request: HttpRequest<any>): Promise<Authentication | null> {
        const siteminderUser = request.getHeaders().get(SiteminderAuthenticationFetcher.SITEMINDER_USER_HEADER);
        if (!siteminderUser) {
            return null;
        }

        return Authentication.build(siteminderUser, List.of("ROLE_USER"));
    }
}
//end::clazz[]
