import { Requires } from "java:io.micronaut.context.annotation";

// tag::imports[]
import { Ordered } from "java:io.micronaut.core.order";
import { HttpRequest, SecFetch } from "java:io.micronaut.http";
import { FetchMetadataRuleResult, HttpRequestFetchMetadataRule } from "java:io.micronaut.security.fetchmetadata";
import { Singleton } from "java:jakarta.inject";
import type { int } from "micronaut";
// end::imports[]

@Requires({ property: "spec.name", value: "PublicResourceFetchMetadataRuleTest" })
// tag::clazz[]
@Singleton
export class PublicResourceFetchMetadataRule implements HttpRequestFetchMetadataRule.Required {

    check(request: HttpRequest<any>, secFetch: SecFetch | null): FetchMetadataRuleResult {
        return request.getPath() === "/favicon.ico"
            ? FetchMetadataRuleResult.ALLOWED
            : FetchMetadataRuleResult.UNKNOWN;
    }

    getOrder(): int {
        return Ordered.HIGHEST_PRECEDENCE;
    }
}
// end::clazz[]
