import { Requires } from "java:io.micronaut.context.annotation";
import { ArgumentBinder } from "java:io.micronaut.core.bind";
import { ArgumentConversionContext } from "java:io.micronaut.core.convert";
import { Argument } from "java:io.micronaut.core.type";
import { HttpRequest } from "java:io.micronaut.http";
import { TypedRequestArgumentBinder } from "java:io.micronaut.http.bind.binders";
import { Authentication } from "java:io.micronaut.security.authentication";
import { SecurityFilter } from "java:io.micronaut.security.filters";
import { Singleton } from "java:jakarta.inject";
import { AuthenticationWithEmail } from "./AuthenticationWithEmail";

@Requires({ property: "spec.name", value: "CustomAuthenticationTest" })
@Singleton
export class AuthenticationWithEmailArgumentBinder implements TypedRequestArgumentBinder.Required<AuthenticationWithEmail> {

    argumentType(): Argument<AuthenticationWithEmail> {
        return Argument.of(AuthenticationWithEmail);
    }

    bind(context: ArgumentConversionContext<AuthenticationWithEmail>,
         source: HttpRequest<any>): ArgumentBinder.BindingResult<AuthenticationWithEmail> {
        if (!source.getAttributes().contains(SecurityFilter.KEY)) {
            return ArgumentBinder.BindingResult.unsatisfied();
        }
        const existing = source.getUserPrincipal(Authentication).orElse(null);
        return existing !== null
            ? ArgumentBinder.BindingResult.converted(AuthenticationWithEmail.of(existing))
            : ArgumentBinder.BindingResult.empty();
    }
}
