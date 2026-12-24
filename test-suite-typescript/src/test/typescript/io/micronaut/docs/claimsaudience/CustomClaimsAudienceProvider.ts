import { Requires } from "java:io.micronaut.context.annotation";
import { ClaimsAudienceProvider } from "java:io.micronaut.security.token.claims";
import { Singleton } from "java:jakarta.inject";
import { List } from "java:java.util";

@Requires({ property: "spec.name", value: "claims-generation-docs" })
//tag::clazz[]
@Singleton
export class CustomClaimsAudienceProvider implements ClaimsAudienceProvider {

    audience(): List<string> {
        return List.of("https://api.example.com");
    }
}
//end::clazz[]
