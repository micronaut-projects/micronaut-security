import { Property, Replaces, Requires } from "java:io.micronaut.context.annotation";
import { Authentication } from "java:io.micronaut.security.authentication";
import { DefaultSecurityService, SecurityService } from "java:io.micronaut.security.utils";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { Map as JavaMap, Optional } from "java:java.util";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { Book } from "../createdby/Book";
import { BookRepository } from "../createdby/BookRepository";

@Requires({ property: "spec.name", value: "CustomPrincipalConverterTest" })
@Replaces(DefaultSecurityService)
@Singleton
export class MockSecurityService implements SecurityService {

    username(): Optional<string> {
        return Optional.of("sherlock");
    }

    getAuthentication(): Optional<Authentication> {
        return Optional.of(Authentication.build("sherlock", JavaMap.of("CUSTOM_ID_ATTR", "my_unique_identifier")));
    }

    isAuthenticated(): boolean {
        return true;
    }

    hasRole(role: string): boolean {
        return false;
    }
}

@Property({ name: "datasources.default.dialect", value: "H2" })
@Property({ name: "datasources.default.schema-generate", value: "CREATE_DROP" })
@Property({ name: "datasources.default.url", value: "jdbc:h2:mem:CustomPrincipalConverterTest;LOCK_TIMEOUT=10000;DB_CLOSE_ON_EXIT=FALSE" })
@Property({ name: "datasources.default.username", value: "sa" })
@Property({ name: "datasources.default.driver-class-name", value: "org.h2.Driver" })
@Property({ name: "spec.name", value: "CustomPrincipalConverterTest" })
@MicronautTest({ transactional: false })
export class CustomPrincipalConverterTest {

    @Inject
    private bookRepository!: BookRepository;

    @Test
    async createdByAndUpdatedByArePopulatedOnSave(): Promise<void> {
        const book = await this.bookRepository.save(new Book(null, "Tropic of Cancer", "Henry Miller", null, null));

        Assertions.assertNotNull(book.id);
        Assertions.assertEquals("my_unique_identifier", book.creator);
        Assertions.assertEquals("my_unique_identifier", book.editor);
    }
}
