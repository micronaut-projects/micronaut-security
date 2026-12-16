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
package io.micronaut.security.oauth2.client;

import io.micronaut.core.annotation.Experimental;
import io.micronaut.core.annotation.Introspected;
import jakarta.validation.constraints.NotBlank;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Information a developer provides when registering an application, an OAuth 2.0 client, with an authorization server.
 *
 * @param name The application name, shown to the user in the authorization prompt.
 * @param iconUrl URL of an icon for the application.
 * @param homepageUrl URL to the application's home page.
 * @param description A short description of the application.
 * @param privacyPolicyUrl A link to the application's privacy policy.
 * @param redirectUrls The redirect URLs of the application. The authorization server must only redirect users to one of these URLs. Never {@code null}; it is unmodifiable.
 * @author Sergio del Amo
 * @see <a href="https://www.oauth.com/oauth2-servers/client-registration/registering-new-application/">OAuth 2.0 Servers - Registering a New Application</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-2">RFC 6749 Section 2: Client Registration</a>
 * @since 5.6.0
 */
@Introspected
@Experimental
public record OauthApplication(
    @NonNull
    @NotBlank
    String name,

    @Nullable
    String iconUrl,

    @Nullable
    String homepageUrl,

    @Nullable
    String description,

    @Nullable
    String privacyPolicyUrl,

    @NonNull
    List<@NotBlank String> redirectUrls
) {

    /**
     * @param name The application name
     * @param iconUrl URL of an icon for the application
     * @param homepageUrl URL to the application's home page
     * @param description A short description of the application
     * @param privacyPolicyUrl A link to the application's privacy policy
     * @param redirectUrls The redirect URLs of the application. {@code null} is treated as an empty list.
     */
    public OauthApplication {
        redirectUrls = redirectUrls == null ? List.of() : List.copyOf(redirectUrls);
    }
}
