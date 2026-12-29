//tag::imports[]
import { Replaces, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest } from "java:io.micronaut.http";
import { ExecutableMethod } from "java:io.micronaut.inject";
import { EndpointSensitivityProcessor } from "java:io.micronaut.management.endpoint";
import { Authentication } from "java:io.micronaut.security.authentication";
import { SecurityRuleResult, SensitiveEndpointRule } from "java:io.micronaut.security.rules";
import { RolesFinder } from "java:io.micronaut.security.token";
import { Singleton } from "java:jakarta.inject";
import { List } from "java:java.util";
//end::imports[]

@Requires({ property: "spec.name", value: "LoggersTest" })
//tag::clazz[]
@Replaces(SensitiveEndpointRule)
@Singleton
export class SensitiveEndpointRuleReplacement extends SensitiveEndpointRule {

    constructor(endpointSensitivityProcessor: EndpointSensitivityProcessor, private readonly rolesFinder: RolesFinder) {
        super(endpointSensitivityProcessor);
    }

    protected override async *checkSensitiveAuthenticated(request: HttpRequest<any>,
                                                          authentication: Authentication,
                                                          method: ExecutableMethod<any, any>): AsyncGenerator<SecurityRuleResult> {
        yield this.rolesFinder.hasAnyRequiredRoles(List.of("ROLE_SYSTEM"), authentication.getRoles())
            ? SecurityRuleResult.ALLOWED : SecurityRuleResult.REJECTED;
    }
}
//end::clazz[]
