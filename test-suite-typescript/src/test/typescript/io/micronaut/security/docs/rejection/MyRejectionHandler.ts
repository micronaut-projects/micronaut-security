//tag::clazz[]
import { Replaces, Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest, MutableHttpResponse } from "java:io.micronaut.http";
import { ErrorResponseProcessor } from "java:io.micronaut.http.server.exceptions.response";
import {
    AuthorizationException, DefaultAuthorizationExceptionHandler, WwwAuthenticateChallengeProvider
} from "java:io.micronaut.security.authentication";
import { RedirectConfiguration, RedirectService } from "java:io.micronaut.security.config";
import { PriorToLoginPersistence } from "java:io.micronaut.security.errors";
import { Singleton } from "java:jakarta.inject";

//end::clazz[]
@Requires({ property: "spec.name", value: "RejectionHandlerOverrideTest" })
//tag::clazz[]
@Singleton
@Replaces(DefaultAuthorizationExceptionHandler)
export class MyRejectionHandler extends DefaultAuthorizationExceptionHandler {

    constructor(errorResponseProcessor: ErrorResponseProcessor<any>,
                redirectConfiguration: RedirectConfiguration,
                redirectService: RedirectService,
                wwwAuthenticateChallengeProviders: WwwAuthenticateChallengeProvider<HttpRequest<any>>[],
                priorToLoginPersistence: PriorToLoginPersistence<any, any> | null) {
        super(errorResponseProcessor, redirectConfiguration, redirectService, wwwAuthenticateChallengeProviders, priorToLoginPersistence);
    }

    override handle(request: HttpRequest<any>, exception: AuthorizationException): MutableHttpResponse<any> {
        //Let the DefaultAuthorizationExceptionHandler create the initial response
        //then add a header
        return super.handle(request, exception).header("X-Reason", "Example Header");
    }
}
//end::clazz[]
