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
package io.micronaut.security.oauth2.endpoint.token.request;

import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.annotation.Internal;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Signalled by {@link DefaultTokenEndpointClient} when a token request fails because the token endpoint url is not an
 * absolute {@code http} or {@code https} url. The message names the OAuth 2.0 client, the setting and the url; the cause,
 * when present, is the failure of the HTTP client.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
public final class InvalidTokenEndpointUrlException extends ConfigurationException {

    /**
     * @param message The message, which names the client, the setting and the url
     * @param cause The failure of the HTTP client, or {@code null} if its message could echo a part of the url which is hidden
     */
    InvalidTokenEndpointUrlException(@NonNull String message, @Nullable Throwable cause) {
        super(message);
        if (cause != null) {
            initCause(cause);
        }
    }
}
