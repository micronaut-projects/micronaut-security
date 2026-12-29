import { Property } from "java:io.micronaut.context.annotation";
import { Authentication } from "java:io.micronaut.security.authentication";
import { ClaimsAudienceProvider, ClaimsGenerator } from "java:io.micronaut.security.token.claims";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { List } from "java:java.util";
import { Assertions, Test } from "java:org.junit.jupiter.api";

@Property({ name: "spec.name", value: "claims-generation-docs" })
@MicronautTest({ startApplication: false })
export class CustomClaimsAudienceProviderTest {

    @Inject
    private claimsAudienceProvider!: ClaimsAudienceProvider;

    @Inject
    private claimsGenerator!: ClaimsGenerator;

    @Test
    customClaimsAudienceProviderSuppliesJwtAudienceClaim(): void {
        const claims = this.claimsGenerator.generateClaims(Authentication.build("sherlock"), 3600);

        Assertions.assertEquals("https://api.example.com", [...this.claimsAudienceProvider.audience()].join());
        Assertions.assertEquals(List.of("https://api.example.com"), claims.get("aud"));
    }
}
