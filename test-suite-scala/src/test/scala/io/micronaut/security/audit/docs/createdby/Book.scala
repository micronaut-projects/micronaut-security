package io.micronaut.security.audit.docs.createdby

// tag::clazz[]
import io.micronaut.data.annotation.{GeneratedValue, Id, MappedEntity}
import io.micronaut.security.annotation.{CreatedBy, UpdatedBy}
import jakarta.validation.constraints.NotBlank
import org.jspecify.annotations.Nullable

@MappedEntity // <1>
case class Book(
  @Id @GeneratedValue id: Long,
  @NotBlank title: String,
  @NotBlank author: String,
  @Nullable @CreatedBy creator: String, // <2>
  @Nullable @UpdatedBy editor: String   // <3>
)
// end::clazz[]
