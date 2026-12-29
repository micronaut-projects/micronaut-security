//tag::imports[]
import { Replaces, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest } from "java:io.micronaut.http";
import { ExecutableMethod } from "java:io.micronaut.inject";
import { EndpointSensitivityProcessor } from "java:io.micronaut.management.endpoint";
import { Authentication } from "java:io.micronaut.security.authentication";
import { SecurityRuleResult, SensitiveEndpointRule } from "java:io.micronaut.security.rules";
import { Singleton } from "java:jakarta.inject";
//end::imports[]
@Requires({ property: "spec.name", value: "SensitiveEndpointRuleReplacementTest" })
//tag::clazz[]
@Singleton
@Replaces(SensitiveEndpointRule)
export class SensitiveEndpointRuleReplacement extends SensitiveEndpointRule {

    constructor(endpointSensitivityProcessor: EndpointSensitivityProcessor) {
        super(endpointSensitivityProcessor);
    }

    protected override async *checkSensitiveAuthenticated(request: HttpRequest<any>,
                                                          authentication: Authentication,
                                                          method: ExecutableMethod<any, any>): AsyncGenerator<SecurityRuleResult> {
        yield SecurityRuleResult.ALLOWED;
    }
}
//end::clazz[]
