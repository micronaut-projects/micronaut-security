package io.micronaut.security.audit.docs.customconverter

import io.micronaut.context.annotation.{Property, Replaces, Requires}
import io.micronaut.data.jdbc.annotation.JdbcRepository
import io.micronaut.data.model.query.builder.sql.Dialect
import io.micronaut.data.repository.CrudRepository
import io.micronaut.security.audit.docs.createdby.Book
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.utils.{DefaultSecurityService, SecurityService}
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Singleton
import org.junit.jupiter.api.Assertions.{assertEquals, assertNotEquals}
import org.junit.jupiter.api.Test

import java.util.Optional

@Property(name = "datasources.default.dialect", value = "H2")
@Property(name = "datasources.default.schema-generate", value = "CREATE_DROP")
@Property(name = "datasources.default.url", value = "jdbc:h2:mem:devDb;LOCK_TIMEOUT=10000;DB_CLOSE_ON_EXIT=FALSE")
@Property(name = "datasources.default.username", value = "sa")
@Property(name = "datasources.default.driver-class-name", value = "org.h2.Driver")
@Property(name = "spec.name", value = "CustomPrincipalConverterTest")
@MicronautTest(transactional = false)
class CustomPrincipalConverterTest(bookRepository: BookRepository):

  @Test
  def testCreatedByUpdatedByPopulatedOnSave(): Unit =
    val book = bookRepository.save(Book(0, "Tropic of Cancer", "Henry Miller", null, null))

    assertNotEquals(0L, book.id)
    assertEquals("my_unique_identifier", book.creator)
    assertEquals("my_unique_identifier", book.editor)

@Requires(property = "spec.name", value = "CustomPrincipalConverterTest")
@Replaces(classOf[DefaultSecurityService])
@Singleton
class MockSecurityService extends SecurityService:

  override def username(): Optional[String] = Optional.of("sherlock")

  override def getAuthentication: Optional[Authentication] =
    Optional.of(Authentication.build("sherlock", java.util.Map.of[String, Object]("CUSTOM_ID_ATTR", "my_unique_identifier")))

  override def isAuthenticated: Boolean = true

  override def hasRole(role: String): Boolean = false

@Requires(property = "spec.name", value = "CustomPrincipalConverterTest")
@JdbcRepository(dialect = Dialect.H2)
trait BookRepository extends CrudRepository[Book, Long]
