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
package io.micronaut.security.oauth2.endpoint.token.request.password;

import io.micronaut.core.annotation.Internal;
import io.micronaut.security.oauth2.endpoint.token.request.InvalidTokenEndpointUrlException;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keeps the configuration details of an {@link InvalidTokenEndpointUrlException} out of the login response.
 *
 * <p>With {@code micronaut.security.authentication-provider-strategy: ALL}, the message of an error of an authentication
 * provider becomes the message of the failed authentication, which an anonymous caller of the login endpoint receives.
 * The message of an {@link InvalidTokenEndpointUrlException} names the client, the property and the url, so the password
 * grant providers log it and signal the failure of the HTTP client instead, as they did before the exception existed.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
final class PasswordGrantTokenRequestErrors {

    private static final Logger LOG = LoggerFactory.getLogger(PasswordGrantTokenRequestErrors.class);

    private PasswordGrantTokenRequestErrors() {
    }

    /**
     * @param error The error signal of the token request
     * @return The failure of the HTTP client for an {@link InvalidTokenEndpointUrlException}, after its message is logged;
     * the error itself otherwise
     */
    @NonNull
    static Throwable withoutConfigurationDetails(@NonNull Throwable error) {
        if (!(error instanceof InvalidTokenEndpointUrlException invalidUrl)) {
            return error;
        }
        LOG.error(invalidUrl.getMessage());
        Throwable cause = invalidUrl.getCause();
        // without a cause which is safe to show, signal a failure which says nothing about the configuration
        return cause != null ? cause : new IllegalStateException("The token request failed. See the application log.");
    }
}
