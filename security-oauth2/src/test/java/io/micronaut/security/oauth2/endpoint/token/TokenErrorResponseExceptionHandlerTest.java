package io.micronaut.security.oauth2.endpoint.token;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.type.Argument;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.errors.IssuingAnAccessTokenErrorCode;
import io.micronaut.security.oauth2.endpoint.token.response.GenericTokenErrorResponse;
import io.micronaut.security.oauth2.endpoint.token.response.TokenError;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import org.json.JSONException;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Property(name = "spec.name", value = TokenErrorResponseExceptionHandlerTest.SPEC_NAME)
@Property(name = "micronaut.application.name", value = "chess")
@Property(name = "micronaut.security.basic-auth.enabled", value = StringUtils.FALSE)
@MicronautTest
class TokenErrorResponseExceptionHandlerTest {

    static final String SPEC_NAME = "TokenErrorResponseExceptionHandlerTest";

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Test
    void invalidGrantIsBadRequestWithErrorAndDescription() throws JSONException {
        HttpResponse<?> response = errorResponse(HttpRequest.GET("/token-errors/invalid-grant"));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertEquals(MediaType.APPLICATION_JSON, response.getContentType().orElseThrow().getName());
        assertEquals("no-store", response.getHeaders().get(HttpHeaders.CACHE_CONTROL));
        assertEquals("no-cache", response.getHeaders().get("Pragma"));
        assertFalse(response.getHeaders().contains(HttpHeaders.WWW_AUTHENTICATE));
        JSONAssert.assertEquals("""
            {"error": "invalid_grant", "error_description": "The authorization code is invalid or expired"}
            """, body(response), true);
    }

    @Test
    void nullMembersAreOmitted() throws JSONException {
        HttpResponse<?> response = errorResponse(HttpRequest.GET("/token-errors/error-uri"));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        JSONAssert.assertEquals("""
            {"error": "invalid_request", "error_uri": "https://example.com/errors/invalid_request"}
            """, body(response), true);
    }

    @Test
    void errorCodeConstructor() throws JSONException {
        HttpResponse<?> response = errorResponse(HttpRequest.GET("/token-errors/unauthorized-client"));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        JSONAssert.assertEquals("""
            {"error": "unauthorized_client", "error_description": "The client may not use this grant type"}
            """, body(response), true);
    }

    @Test
    void extensionErrorCodesArePreserved() throws JSONException {
        HttpResponse<?> response = errorResponse(HttpRequest.GET("/token-errors/invalid-target"));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        JSONAssert.assertEquals("""
            {"error": "invalid_target"}
            """, body(response), true);
    }

    @Test
    void invalidClientWithoutAuthorizationHeaderIsBadRequest() throws JSONException {
        HttpResponse<?> response = errorResponse(HttpRequest.GET("/token-errors/invalid-client"));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertFalse(response.getHeaders().contains(HttpHeaders.WWW_AUTHENTICATE));
        JSONAssert.assertEquals("""
            {"error": "invalid_client", "error_description": "Client authentication failed"}
            """, body(response), true);
    }

    @Test
    void invalidClientWithAuthorizationHeaderIsUnauthorizedWithChallengeForTheSchemeUsed() throws JSONException {
        HttpResponse<?> response = errorResponse(HttpRequest.GET("/token-errors/invalid-client")
            .basicAuth("s6BhdRkqt3", "wrong-secret"));

        assertEquals(HttpStatus.UNAUTHORIZED, response.getStatus());
        assertEquals("Basic realm=\"chess\"", response.getHeaders().get(HttpHeaders.WWW_AUTHENTICATE));
        assertEquals("no-store", response.getHeaders().get(HttpHeaders.CACHE_CONTROL));
        JSONAssert.assertEquals("""
            {"error": "invalid_client", "error_description": "Client authentication failed"}
            """, body(response), true);
    }

    @Test
    void otherErrorsIgnoreTheAuthorizationHeader() {
        HttpResponse<?> response = errorResponse(HttpRequest.GET("/token-errors/invalid-grant")
            .basicAuth("s6BhdRkqt3", "secret"));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertFalse(response.getHeaders().contains(HttpHeaders.WWW_AUTHENTICATE));
    }

    @Test
    void exceptionMessageIsTheErrorCodeOnly() {
        TokenErrorResponseException exception = new TokenErrorResponseException(TokenError.INVALID_GRANT, "code abc expired");
        assertEquals("invalid_grant", exception.getMessage());
        assertEquals(new GenericTokenErrorResponse("invalid_grant", "code abc expired", null), exception.getErrorResponse());
    }

    @Test
    void errorResponseIsRequired() {
        assertThrows(NullPointerException.class, () -> new TokenErrorResponseException((GenericTokenErrorResponse) null));
    }

    private HttpResponse<?> errorResponse(HttpRequest<?> request) {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class, () -> client.exchange(request, Argument.of(String.class), Argument.of(String.class)));
        return e.getResponse();
    }

    private static String body(HttpResponse<?> response) {
        return response.getBody(String.class).orElseThrow();
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Secured(SecurityRule.IS_ANONYMOUS)
    @Controller("/token-errors")
    static class TokenErrorsController {

        @Get("/invalid-grant")
        String invalidGrant() {
            throw new TokenErrorResponseException(TokenError.INVALID_GRANT, "The authorization code is invalid or expired");
        }

        @Get("/error-uri")
        String errorUri() {
            throw new TokenErrorResponseException(new GenericTokenErrorResponse("invalid_request", null, "https://example.com/errors/invalid_request"));
        }

        @Get("/unauthorized-client")
        String unauthorizedClient() {
            throw new TokenErrorResponseException(IssuingAnAccessTokenErrorCode.UNAUTHORIZED_CLIENT, "The client may not use this grant type");
        }

        @Get("/invalid-target")
        String invalidTarget() {
            throw new TokenErrorResponseException(new GenericTokenErrorResponse("invalid_target", null, null));
        }

        @Get("/invalid-client")
        String invalidClient() {
            throw new TokenErrorResponseException(TokenError.INVALID_CLIENT, "Client authentication failed");
        }
    }
}
