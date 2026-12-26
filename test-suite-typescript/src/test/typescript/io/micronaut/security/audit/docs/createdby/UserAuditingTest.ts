import { Property, Replaces, Requires } from "java:io.micronaut.context.annotation";
import { Authentication } from "java:io.micronaut.security.authentication";
import { DefaultSecurityService, SecurityService } from "java:io.micronaut.security.utils";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Singleton } from "java:jakarta.inject";
import { Optional } from "java:java.util";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { Book } from "./Book";
import { BookRepository } from "./BookRepository";

@Requires({ property: "spec.name", value: "UserAuditingTest" })
@Replaces(DefaultSecurityService)
@Singleton
export class MockSecurityService implements SecurityService {

    username(): Optional<string> {
        return Optional.of("sherlock");
    }

    getAuthentication(): Optional<Authentication> {
        return Optional.of(Authentication.build("sherlock"));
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
@Property({ name: "datasources.default.url", value: "jdbc:h2:mem:UserAuditingTest;LOCK_TIMEOUT=10000;DB_CLOSE_ON_EXIT=FALSE" })
@Property({ name: "datasources.default.username", value: "sa" })
@Property({ name: "datasources.default.driver-class-name", value: "org.h2.Driver" })
@Property({ name: "spec.name", value: "UserAuditingTest" })
@MicronautTest({ transactional: false })
export class UserAuditingTest {

    @Inject
    private bookRepository!: BookRepository;

    @Test
    async createdByAndUpdatedByArePopulatedOnSave(): Promise<void> {
        const book = await this.bookRepository.save(new Book(null, "Tropic of Cancer", "Henry Miller", null, null));

        Assertions.assertNotNull(book.id);
        Assertions.assertEquals("sherlock", book.creator);
        Assertions.assertEquals("sherlock", book.editor);
    }
}
