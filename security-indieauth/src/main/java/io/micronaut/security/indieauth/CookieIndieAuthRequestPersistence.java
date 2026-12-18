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
package io.micronaut.security.indieauth;

import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.security.oauth2.endpoint.authorization.CookiePersistence;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

/**
 * Keeps the {@link IndieAuthRequest} in a cookie.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
@Requires(beans = CookieIndieAuthRequestPersistenceConfiguration.class)
final class CookieIndieAuthRequestPersistence extends CookiePersistence implements IndieAuthRequestPersistence {

    CookieIndieAuthRequestPersistence(CookieIndieAuthRequestPersistenceConfiguration configuration) {
        super(configuration);
    }

    @Override
    public void persist(HttpRequest<?> request, MutableHttpResponse<?> response, IndieAuthRequest indieAuthRequest) {
        save(request, response, indieAuthRequest.encode());
    }

    @Override
    public @Nullable IndieAuthRequest retrieve(HttpRequest<?> request) {
        return IndieAuthRequest.decode(retrieveValue(request).orElse(null));
    }
}
