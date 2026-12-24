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

import io.micronaut.context.annotation.Secondary;
import io.micronaut.core.annotation.Internal;
import io.micronaut.security.oauth2.client.OauthApplication;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Default implementation of {@link RedirectUriValidator}. It uses exact string matching.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
@Secondary
@Singleton
final class DefaultRedirectUriValidator implements RedirectUriValidator {

    @Override
    @Nullable
    public String resolve(@NonNull OauthApplication application, @Nullable String redirectUri) {
        List<String> redirectUrls = application.redirectUrls();
        if (redirectUri == null) {
            return redirectUrls.size() == 1 ? redirectUrls.getFirst() : null;
        }
        return redirectUrls.contains(redirectUri) ? redirectUri : null;
    }
}
