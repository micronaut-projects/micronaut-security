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

import io.micronaut.security.errors.ErrorCode;
import io.micronaut.security.oauth2.endpoint.token.response.GenericTokenErrorResponse;
import io.micronaut.security.oauth2.endpoint.token.response.TokenError;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Objects;

/**
 * Exception that a token endpoint throws to reject an access token request. {@link TokenErrorResponseExceptionHandler}
 * turns it into the error response that RFC 6749 section 5.2 defines.
 *
 * <p>The error description is sent to the client. Do not put secrets, tokens or internal details in it.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-5.2">RFC 6749 5.2 Error Response</a>
 */
public class TokenErrorResponseException extends RuntimeException {

    @NonNull
    private final GenericTokenErrorResponse errorResponse;

    /**
     * @param errorResponse The error response to send to the client
     */
    public TokenErrorResponseException(@NonNull GenericTokenErrorResponse errorResponse) {
        super(Objects.requireNonNull(errorResponse, "errorResponse must not be null").error());
        this.errorResponse = errorResponse;
    }

    /**
     * @param error An error code that RFC 6749 section 5.2 defines
     * @param errorDescription Human-readable ASCII text that helps the client developer understand the error
     */
    public TokenErrorResponseException(@NonNull TokenError error, @Nullable String errorDescription) {
        this(new GenericTokenErrorResponse(error.toString(), errorDescription, null));
    }

    /**
     * @param error The error code
     * @param errorDescription Human-readable ASCII text that helps the client developer understand the error
     */
    public TokenErrorResponseException(@NonNull ErrorCode error, @Nullable String errorDescription) {
        this(new GenericTokenErrorResponse(error.getErrorCode(), errorDescription, null));
    }

    /**
     * @return The error response to send to the client
     */
    @NonNull
    public GenericTokenErrorResponse getErrorResponse() {
        return errorResponse;
    }
}
