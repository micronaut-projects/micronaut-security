//tag::clazz[]
import { GeneratedValue, Id, MappedEntity } from "java:io.micronaut.data.annotation";
import { CreatedBy, UpdatedBy } from "java:io.micronaut.security.annotation";
import { NotBlank } from "java:jakarta.validation.constraints";
import type { long } from "micronaut";

@MappedEntity // <1>
export class Book {

    constructor(
        @Id
        @GeneratedValue
        public id: long | null,

        @NotBlank
        public title: string,

        @NotBlank
        public author: string,

        @CreatedBy // <2>
        public creator: string | null,

        @UpdatedBy // <3>
        public editor: string | null
    ) {
    }
}
//end::clazz[]
