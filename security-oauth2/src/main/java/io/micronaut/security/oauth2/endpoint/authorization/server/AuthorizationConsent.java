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
package io.micronaut.security.oauth2.endpoint.authorization.server;

import io.micronaut.core.annotation.Experimental;
import org.jspecify.annotations.NonNull;

import java.net.URI;
import java.util.List;
import java.util.Objects;

/**
 * The outcome of asking for the resource owner's consent to an authorization request.
 *
 * @author Sergio del Amo
 * @see AuthorizationConsentHandler
 * @since 5.6.0
 */
@Experimental
public sealed interface AuthorizationConsent {

    /**
     * @param scopes The scopes the resource owner granted
     * @return The resource owner granted the authorization request
     */
    @NonNull
    static AuthorizationConsent approved(@NonNull List<String> scopes) {
        return new Approved(scopes);
    }

    /**
     * @return The resource owner or the authorization server denied the authorization request
     */
    @NonNull
    static AuthorizationConsent denied() {
        return new Denied();
    }

    /**
     * @param location Where to send the user-agent, typically the consent page of the application
     * @return The resource owner has to be asked
     */
    @NonNull
    static AuthorizationConsent redirect(@NonNull URI location) {
        return new Redirect(location);
    }

    /**
     * The resource owner granted the authorization request. The authorization endpoint issues an authorization code.
     *
     * @param scopes The scopes the resource owner granted. They may be fewer than the scopes the client requested.
     */
    record Approved(@NonNull List<String> scopes) implements AuthorizationConsent {

        /**
         * @param scopes The granted scopes. {@code null} is treated as an empty list.
         */
        public Approved {
            scopes = scopes == null ? List.of() : List.copyOf(scopes);
        }
    }

    /**
     * The resource owner or the authorization server denied the authorization request. The authorization endpoint
     * sends the user-agent back to the client with the {@code access_denied} error.
     */
    record Denied() implements AuthorizationConsent {
    }

    /**
     * The resource owner has to be asked. The authorization endpoint sends the user-agent to the location, typically
     * the consent page of the application. Once the resource owner decides, that page sends the user-agent back to the
     * authorization endpoint with the parameters of the original authorization request.
     *
     * @param location Where to send the user-agent. It is not validated: never build it from request parameters.
     */
    record Redirect(@NonNull URI location) implements AuthorizationConsent {

        /**
         * @param location Where to send the user-agent
         */
        public Redirect {
            Objects.requireNonNull(location, "location must not be null");
        }
    }
}
