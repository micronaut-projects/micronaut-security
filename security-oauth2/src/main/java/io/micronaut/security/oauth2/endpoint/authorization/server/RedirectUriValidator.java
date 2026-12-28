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
import io.micronaut.security.oauth2.client.OauthApplication;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Decides where the authorization endpoint sends the user-agent back to. The authorization endpoint never redirects
 * to a URI this validator did not return.
 *
 * <p>The default implementation compares the {@code redirect_uri} parameter with the redirect URLs of the application
 * using exact string matching, and accepts a request without {@code redirect_uri} only if the application has exactly
 * one redirect URL.</p>
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2">RFC 6749 Section 3.1.2: Redirection Endpoint</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9700#section-4.1">RFC 9700 Section 4.1: Insufficient Redirection URI Validation</a>
 * @since 5.6.0
 */
@Experimental
@FunctionalInterface
public interface RedirectUriValidator {

    /**
     * Resolves the redirect URI of an authorization request.
     *
     * @param application The application that makes the authorization request
     * @param redirectUri The {@code redirect_uri} parameter of the authorization request, or {@code null} if the request has none.
     * @return The URI to send the user-agent back to, or {@code null} to reject the authorization request.
     */
    @Nullable
    String resolve(@NonNull OauthApplication application, @Nullable String redirectUri);
}
