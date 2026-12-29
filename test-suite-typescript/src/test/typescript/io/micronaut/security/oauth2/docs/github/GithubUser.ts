//tag::clazz[]
import { SnakeCaseStrategy } from "java:io.micronaut.serde.config.naming";
import { Serdeable } from "java:io.micronaut.serde.annotation";

@Serdeable({ naming: SnakeCaseStrategy })
export class GithubUser {

    constructor(
        public login: string,
        public name: string | null,
        public email: string | null
    ) {
    }
}
//end::clazz[]
