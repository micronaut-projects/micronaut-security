/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.security.oauth2.endpoint.token;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Produces;
import io.micronaut.http.server.exceptions.ExceptionHandler;
import io.micronaut.runtime.ApplicationConfiguration;
import io.micronaut.security.authentication.WwwAuthenticateChallenge;
import io.micronaut.security.errors.ErrorResponse;
import io.micronaut.security.oauth2.endpoint.token.response.GenericTokenErrorResponse;
import io.micronaut.security.oauth2.endpoint.token.response.TokenError;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Answers a {@link TokenErrorResponseException} with the error response that RFC 6749 section 5.2 defines: a JSON
 * object with {@code error} and, when present, {@code error_description} and {@code error_uri}, and the
 * {@code Cache-Control: no-store} and {@code Pragma: no-cache} headers.
 *
 * <p>The status is 400 (Bad Request). For {@code invalid_client}, when the client tried to authenticate with the
 * {@code Authorization} request header, the status is 401 (Unauthorized) and the response includes a
 * {@code WWW-Authenticate} header with the authentication scheme the client used.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.2">RFC 6749 5.2 Error Response</a>
 */
@Requires(classes = ExceptionHandler.class)
@Produces
@Singleton
public class TokenErrorResponseExceptionHandler implements ExceptionHandler<TokenErrorResponseException, MutableHttpResponse<?>> {

    private static final String NO_STORE = "no-store";
    private static final String NO_CACHE = "no-cache";
    private static final String PRAGMA = "Pragma";
    private static final String PARAM_REALM = "realm";

    private final ApplicationConfiguration applicationConfiguration;

    /**
     * @param applicationConfiguration Application configuration, whose name is the realm of the {@code WWW-Authenticate} challenge
     */
    public TokenErrorResponseExceptionHandler(ApplicationConfiguration applicationConfiguration) {
        this.applicationConfiguration = applicationConfiguration;
    }

    @Override
    public MutableHttpResponse<?> handle(HttpRequest request, TokenErrorResponseException exception) {
        GenericTokenErrorResponse errorResponse = exception.getErrorResponse();
        String authScheme = TokenError.INVALID_CLIENT.toString().equals(errorResponse.error())
            ? authorizationScheme(request)
            : null;
        MutableHttpResponse<?> response = HttpResponse.status(authScheme != null ? HttpStatus.UNAUTHORIZED : HttpStatus.BAD_REQUEST)
            .contentType(MediaType.APPLICATION_JSON_TYPE)
            .header(HttpHeaders.CACHE_CONTROL, NO_STORE)
            .header(PRAGMA, NO_CACHE)
            .body(responseBody(errorResponse));
        if (authScheme != null) {
            response.header(HttpHeaders.WWW_AUTHENTICATE, wwwAuthenticateChallenge(authScheme));
        }
        return response;
    }

    /**
     * @param errorResponse The error response
     * @return The body of the HTTP response, without the members whose value is {@code null}
     */
    @NonNull
    protected Map<String, Object> responseBody(@NonNull GenericTokenErrorResponse errorResponse) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(ErrorResponse.JSON_KEY_ERROR, errorResponse.error());
        if (errorResponse.errorDescription() != null) {
            body.put(ErrorResponse.JSON_KEY_ERROR_DESCRIPTION, errorResponse.errorDescription());
        }
        if (errorResponse.errorUri() != null) {
            body.put(ErrorResponse.JSON_KEY_ERROR_URI, errorResponse.errorUri());
        }
        return body;
    }

    /**
     * @param authScheme The authentication scheme the client used in the {@code Authorization} request header
     * @return The value of the {@code WWW-Authenticate} response header
     */
    @NonNull
    protected String wwwAuthenticateChallenge(@NonNull String authScheme) {
        WwwAuthenticateChallenge.Builder builder = WwwAuthenticateChallenge.builder().authScheme(authScheme);
        applicationConfiguration.getName().ifPresent(name -> builder.param(PARAM_REALM, name));
        return builder.build().toString();
    }

    @Nullable
    private static String authorizationScheme(HttpRequest<?> request) {
        String authorization = request.getHeaders().get(HttpHeaders.AUTHORIZATION);
        if (StringUtils.isEmpty(authorization)) {
            return null;
        }
        String scheme = authorization.trim().split("\\s+", 2)[0];
        return StringUtils.hasText(scheme) ? scheme : null;
    }
}
