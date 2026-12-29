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
package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.core.annotation.Experimental;
import org.jspecify.annotations.Nullable;

/**
 * Signaled when the client metadata document of a client identifier cannot be used. The message never contains the
 * client identifier, an address, or values read from the document, so it is safe to log. The cause may contain them, and
 * text chosen by the host, with line breaks.
 *
 * <p>Answer an unauthenticated user with a generic error. Do not echo the reason, the message or the cause: they tell the
 * user what the server found at a URL the user chose.</p>
 *
 * @see ReactiveClientMetadataHttpClient
 * @since 5.6.0
 */
@Experimental
public final class InvalidClientMetadataException extends RuntimeException {

    private final Reason reason;

    private final @Nullable String documentClientId;

    private final @Nullable Integer status;

    /**
     * @param reason Why the client metadata document cannot be used.
     * @param message The detail message.
     */
    public InvalidClientMetadataException(Reason reason, String message) {
        this(reason, message, null, null);
    }

    /**
     * @param reason Why the client metadata document cannot be used.
     * @param message The detail message.
     * @param documentClientId The {@code client_id} of the document, if one was read.
     * @param cause The cause.
     */
    public InvalidClientMetadataException(Reason reason,
                                          String message,
                                          @Nullable String documentClientId,
                                          @Nullable Throwable cause) {
        this(reason, message, documentClientId, cause, null);
    }

    /**
     * @param reason Why the client metadata document cannot be used.
     * @param message The detail message.
     * @param documentClientId The {@code client_id} of the document, if one was read.
     * @param cause The cause.
     * @param status The HTTP status of the response, if it is the reason.
     */
    public InvalidClientMetadataException(Reason reason,
                                          String message,
                                          @Nullable String documentClientId,
                                          @Nullable Throwable cause,
                                          @Nullable Integer status) {
        super(message, cause);
        this.reason = reason;
        this.documentClientId = documentClientId;
        this.status = status;
    }

    /**
     * @return Why the client metadata document cannot be used.
     */
    public Reason getReason() {
        return reason;
    }

    /**
     * @return The {@code client_id} of the document, or {@code null} if no document was read or it has no
     * {@code client_id}. It is untrusted input.
     */
    @Nullable
    public String getDocumentClientId() {
        return documentClientId;
    }

    /**
     * The HTTP status of the response, for the reasons {@link Reason#UNEXPECTED_STATUS} and {@link Reason#REDIRECT}. A caller
     * can tell a temporary failure, such as 503 (Service Unavailable) or 429 (Too Many Requests), from a terminal one
     * with it, as Section 6.1 of the OAuth Client ID Metadata Document draft asks, for example to keep using cached metadata.
     *
     * @return The HTTP status of the response, or {@code null} if the reason is not a status.
     */
    @Nullable
    public Integer getStatus() {
        return status;
    }

    /**
     * Why a client metadata document cannot be used.
     */
    public enum Reason {
        /**
         * The client identifier is not a valid client metadata document URL.
         */
        INVALID_CLIENT_ID_URL,

        /**
         * The client identifier URL responded with a redirect, and redirects are not followed.
         */
        REDIRECT,

        /**
         * The document cannot be fetched: the host does not exist, has an address which is not allowed, or cannot be
         * connected to, the request timed out, or too many requests are in flight. These are not told apart, so that the reason does not reveal which
         * internal hosts exist.
         */
        UNREACHABLE,

        /**
         * The client identifier URL responded with a status which is neither 200 nor a redirect.
         */
        UNEXPECTED_STATUS,

        /**
         * The client metadata document is too large.
         */
        TOO_LARGE,

        /**
         * The response does not have exactly one content type, or it is neither {@code application/json} nor {@code application/*+json}.
         */
        UNSUPPORTED_CONTENT_TYPE,

        /**
         * No client metadata document was returned.
         */
        NO_DOCUMENT,

        /**
         * The client metadata document is not a valid JSON document with a single object, or a property does not have the
         * type it is defined with.
         */
        UNREADABLE_DOCUMENT,

        /**
         * The client metadata document has no {@code client_id}.
         */
        MISSING_CLIENT_ID,

        /**
         * The {@code client_id} of the client metadata document is not equal to the URL it was fetched from.
         */
        CLIENT_ID_MISMATCH,

        /**
         * The client metadata document contains a shared secret ({@code client_secret} or
         * {@code client_secret_expires_at}), a symmetric key, or an authentication method based on a shared secret.
         */
        SHARED_SECRET,

        /**
         * A key of the {@code jwks} of the client metadata document has private key material.
         */
        PRIVATE_KEY,

        /**
         * The client metadata document has both {@code jwks} and {@code jwks_uri}.
         */
        CONFLICTING_KEY_SOURCES,

        /**
         * The {@code token_endpoint_auth_method} of the client metadata document is not one of its
         * {@code token_endpoint_auth_methods_supported}.
         */
        INCONSISTENT_AUTH_METHODS,

        /**
         * The client selected or advertised {@code none} as a client authentication signing algorithm.
         */
        NONE_SIGNING_ALG,

        /**
         * The selected signing algorithm is missing from {@code token_endpoint_auth_signing_alg_values_supported}.
         *
         * @since 5.6.0
         */
        INCONSISTENT_SIGNING_ALGS
    }
}
