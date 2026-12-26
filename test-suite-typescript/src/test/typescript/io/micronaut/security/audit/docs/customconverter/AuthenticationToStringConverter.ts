//tag::clazz[]
import { Requires } from "java:io.micronaut.context.annotation";
import { ConversionContext, TypeConverter } from "java:io.micronaut.core.convert";
import { Authentication } from "java:io.micronaut.security.authentication";
import { Singleton } from "java:jakarta.inject";
import { Class } from "java:java.lang";
import { Optional } from "java:java.util";

//end::clazz[]
@Requires({ property: "spec.name", value: "CustomPrincipalConverterTest" })
//tag::clazz[]
@Singleton
export class AuthenticationToStringConverter implements TypeConverter.Required<Authentication, string> { // <1>

    convert(authentication: Authentication, targetType: Class<string>, context: ConversionContext): Optional<string> {
        return Optional.ofNullable(authentication.getAttributes().get("CUSTOM_ID_ATTR")).map(id => String(id)); // <2>
    }
}
//end::clazz[]
