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
import io.micronaut.http.HttpRequest;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.oauth2.client.OauthApplication;
import org.jspecify.annotations.NonNull;

/**
 * Decides whether the resource owner consents to an authorization request. The authorization endpoint calls it for
 * every valid authorization request of an authenticated user.
 *
 * <p>The default implementation denies every request. An application replaces it to approve its first-party
 * applications, to look up a decision the resource owner already made, or to send the resource owner to a consent
 * page.</p>
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-4.1">RFC 6749 Section 4.1: Authorization Code Grant</a>
 * @since 5.6.0
 */
@Experimental
@FunctionalInterface
public interface AuthorizationConsentHandler {

    /**
     * @param request The HTTP request to the authorization endpoint
     * @param authentication The authenticated resource owner
     * @param application The application that makes the authorization request
     * @param authorizationRequest The validated authorization request
     * @return The outcome: approved, denied, or a redirect to ask the resource owner.
     */
    @NonNull
    AuthorizationConsent consent(@NonNull HttpRequest<?> request,
                                 @NonNull Authentication authentication,
                                 @NonNull OauthApplication application,
                                 @NonNull AuthorizationCodeRequest authorizationRequest);
}
