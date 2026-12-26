import { Authentication } from "java:io.micronaut.security.authentication";
import { Serdeable } from "java:io.micronaut.serde.annotation";

@Serdeable
export class AuthenticationWithEmail {

    constructor(public username: string, public email: string | null) {
    }

    static of(authentication: Authentication): AuthenticationWithEmail {
        const email = authentication.getAttributes().get("email");
        return new AuthenticationWithEmail(authentication.getName(), email === null ? null : String(email));
    }
}
