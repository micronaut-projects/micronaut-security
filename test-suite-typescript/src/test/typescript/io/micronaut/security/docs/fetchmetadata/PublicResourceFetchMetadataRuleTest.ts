import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpHeaders, HttpRequest, HttpStatus, MediaType } from "java:io.micronaut.http";
import { Controller, Get } from "java:io.micronaut.http.annotation";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { SecurityRule } from "java:io.micronaut.security.rules";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { failure } from "../failure";

@Requires({ property: "spec.name", value: "PublicResourceFetchMetadataRuleTest" })
@Secured(SecurityRule.IS_ANONYMOUS)
@Controller
export class PublicResourceController {

    @Get({ uri: "/favicon.ico", produces: MediaType.TEXT_PLAIN })
    favicon(): string {
        return "icon";
    }

    @Get({ uri: "/account", produces: MediaType.TEXT_PLAIN })
    account(): string {
        return "account";
    }
}

@Property({ name: "spec.name", value: "PublicResourceFetchMetadataRuleTest" })
@MicronautTest
export class PublicResourceFetchMetadataRuleTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async crossSiteSubresourceRequestsReachOnlyThePublicResource(): Promise<void> {
        Assertions.assertEquals("icon", await this.client.retrieve(this.crossSiteImage("/favicon.ico")));

        const e = await failure(this.client.retrieve(this.crossSiteImage("/account")));
        Assertions.assertEquals(HttpStatus.FORBIDDEN, e.getStatus());
    }

    private crossSiteImage(path: string): HttpRequest<any> {
        return HttpRequest.GET(path)
            .header(HttpHeaders.SEC_FETCH_SITE, "cross-site")
            .header(HttpHeaders.SEC_FETCH_MODE, "no-cors")
            .header(HttpHeaders.SEC_FETCH_DEST, "image");
    }
}
