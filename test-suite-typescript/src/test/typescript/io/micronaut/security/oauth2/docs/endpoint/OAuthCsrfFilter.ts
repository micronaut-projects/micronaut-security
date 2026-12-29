//tag::imports[]
import { Requires } from "java:io.micronaut.context.annotation";
import { HttpRequest, HttpResponse, HttpStatus, MutableHttpResponse } from "java:io.micronaut.http";
import { Filter } from "java:io.micronaut.http.annotation";
import { HttpServerFilter, ServerFilterChain } from "java:io.micronaut.http.filter";

//end::imports[]
@Requires({ property: "oauth.csrf" })
//tag::class[]
@Filter(["/oauth/login", "/oauth/login/*"])
export class OAuthCsrfFilter implements HttpServerFilter.Required {

    async *doFilter(request: HttpRequest<any>, chain: ServerFilterChain): AsyncGenerator<MutableHttpResponse<any>> {
        const requestParameter = request.getParameters().get("_csrf");
        const cookieValue = request.getCookies().findCookie("_csrf").map(cookie => cookie.getValue()).orElse(null);

        if (cookieValue === null || cookieValue !== requestParameter) {
            yield HttpResponse.status(HttpStatus.FORBIDDEN);
            return;
        }

        yield* chain.proceed(request);
    }
}
//end::class[]
