import { Requires } from "java:io.micronaut.context.annotation";
import { OneObject } from "java:io.micronaut.context.typescript";
import { PasswordEncoder } from "java:io.micronaut.security.password";
import { Singleton } from "java:jakarta.inject";

@Requires({ property: "spec.name", value: "PasswordEncodingTest" })
//tag::clazz[]
@Singleton
@OneObject // every thread that signs users in reads the same passwords
export class EncodedPasswords {

    private readonly encodedPasswords = new Map<string, string>();

    put(username: string, encodedPassword: string): void {
        this.encodedPasswords.set(username, encodedPassword);
    }

    get(username: string): string | null {
        return this.encodedPasswords.get(username) ?? null;
    }
}

//end::clazz[]
@Requires({ property: "spec.name", value: "PasswordEncodingTest" })
//tag::clazz[]
@Singleton
export class UserStore {

    constructor(private readonly encodedPasswords: EncodedPasswords,
                private readonly passwordEncoder: PasswordEncoder) {
    }

    register(username: string, rawPassword: string): void {
        this.encodedPasswords.put(username, this.passwordEncoder.encode(rawPassword)); // <1>
    }

    findEncodedPassword(username: string): string | null {
        return this.encodedPasswords.get(username);
    }
}
//end::clazz[]
