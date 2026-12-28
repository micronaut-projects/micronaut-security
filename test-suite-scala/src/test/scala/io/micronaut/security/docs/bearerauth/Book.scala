package io.micronaut.security.docs.bearerauth

import io.micronaut.serde.annotation.Serdeable

@Serdeable
case class Book(isbn: String, name: String)
