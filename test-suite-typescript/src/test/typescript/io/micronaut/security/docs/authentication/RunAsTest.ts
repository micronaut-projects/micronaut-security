import { Property, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest } from "java:io.micronaut.http";
import { Controller, Get } from "java:io.micronaut.http.annotation";
import { HttpClient } from "java:io.micronaut.http.client";
import { Client } from "java:io.micronaut.http.client.annotation";
import { Secured } from "java:io.micronaut.security.annotation";
import { Authentication, AuthenticationRequest, AuthenticationResponse } from "java:io.micronaut.security.authentication";
import { HttpRequestAuthenticationProvider } from "java:io.micronaut.security.authentication.provider";
import { SecurityContextHolder } from "java:io.micronaut.security.context";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { List, Map as JavaMap } from "java:java.util";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { RunAsService } from "./RunAsService";

@Requires({ property: "spec.name", value: "RunAsTest" })
@Singleton
export class RunAsProvider<B> implements HttpRequestAuthenticationProvider.Required<B> {

    authenticate(requestContext: HttpRequest<B> | null, authRequest: AuthenticationRequest<string, string>): AuthenticationResponse {
        return AuthenticationResponse.success("john", List.of("ROLE_STARK"), JavaMap.of("family_name", "Snow", "given_name", "John"));
    }
}

@Requires({ property: "spec.name", value: "RunAsTest" })
@Singleton
export class AuthService {

    auth(): Authentication | null {
        return SecurityContextHolder.getSecurityContext().getAuthentication();
    }
}

@Requires({ property: "spec.name", value: "RunAsTest" })
@Controller("/runAs")
export class RunAsController {

    constructor(private readonly runAsService: RunAsService, private readonly authService: AuthService) {
    }

    @Secured("ROLE_STARK")
    @Get
    index(): string[] {
        return [describe(this.runAsService.changeAuth()!), describe(this.authService.auth()!)];
    }
}

function describe(authentication: Authentication): string {
    const attributes = authentication.getAttributes();
    return [authentication.getName(), ...authentication.getRoles(), attributes.get("given_name"), attributes.get("family_name")].join(" ");
}

@Property({ name: "spec.name", value: "RunAsTest" })
@MicronautTest
export class RunAsTest {

    @Inject
    @Client("/")
    private client!: HttpClient;

    @Test
    async runAsChangesTheAuthenticationForTheScopeOfAClass(): Promise<void> {
        const authentications = await this.client.retrieve(HttpRequest.GET("/runAs").basicAuth("john", "ilikedaenerys"));

        Assertions.assertEquals('["aegon ROLE_STARK TARGARYEN Aegon Targaryen","john ROLE_STARK John Snow"]', authentications);
    }
}
