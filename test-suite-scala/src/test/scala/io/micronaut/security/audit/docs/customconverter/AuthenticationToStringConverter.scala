package io.micronaut.security.audit.docs.customconverter

// tag::clazz[]
import io.micronaut.context.annotation.Requires
import io.micronaut.core.convert.{ConversionContext, TypeConverter}
import io.micronaut.security.authentication.Authentication
import jakarta.inject.Singleton

import java.util.Optional

// end::clazz[]
@Requires(property = "spec.name", value = "CustomPrincipalConverterTest")
// tag::clazz[]
@Singleton
class AuthenticationToStringConverter extends TypeConverter[Authentication, String]: // <1>

  override def convert(authentication: Authentication, targetType: Class[String], context: ConversionContext): Optional[String] =
    Optional.ofNullable(authentication.getAttributes.get("CUSTOM_ID_ATTR")).map(_.toString) // <2>
// end::clazz[]
