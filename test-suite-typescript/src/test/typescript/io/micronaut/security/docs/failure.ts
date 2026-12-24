import { HttpClientResponseException } from "java:io.micronaut.http.client.exceptions";

/** The error response of a request that is expected to fail. */
export async function failure(request: PromiseLike<unknown>): Promise<HttpClientResponseException> {
    try {
        await request;
    } catch (e) {
        if (e instanceof HttpClientResponseException) {
            return e;
        }
        throw e;
    }
    throw new Error("The request was expected to fail");
}
