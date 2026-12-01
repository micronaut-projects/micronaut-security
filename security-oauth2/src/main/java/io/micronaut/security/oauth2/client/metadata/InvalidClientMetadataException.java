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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Signalled when the client metadata document of a client identifier cannot be used. The message never contains the
 * client identifier or values read from the document, so it is safe to log.
 *
 * @see ReactiveClientMetadataHttpClient
 * @since 5.6.0
 */
@Experimental
public final class InvalidClientMetadataException extends RuntimeException {

    private final Reason reason;

    private final @Nullable String documentClientId;

    /**
     * @param reason Why the client metadata document cannot be used.
     * @param message The detail message.
     */
    public InvalidClientMetadataException(@NonNull Reason reason, @NonNull String message) {
        this(reason, message, null, null);
    }

    /**
     * @param reason Why the client metadata document cannot be used.
     * @param message The detail message.
     * @param documentClientId The {@code client_id} of the document, if one was read.
     * @param cause The cause.
     */
    public InvalidClientMetadataException(@NonNull Reason reason,
                                          @NonNull String message,
                                          @Nullable String documentClientId,
                                          @Nullable Throwable cause) {
        super(message, cause);
        this.reason = reason;
        this.documentClientId = documentClientId;
    }

    /**
     * @return Why the client metadata document cannot be used.
     */
    @NonNull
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
         * No client metadata document was returned: the {@link ReactiveClientMetadataHttpClient} completed without
         * emitting. The default implementation signals an
         * {@link io.micronaut.http.client.exceptions.HttpClientException} for a response without a body instead.
         */
        NO_DOCUMENT,

        /**
         * The client metadata document has no {@code client_id}.
         */
        MISSING_CLIENT_ID,

        /**
         * The {@code client_id} of the client metadata document is not equal to the URL it was fetched from.
         */
        CLIENT_ID_MISMATCH
    }
}
