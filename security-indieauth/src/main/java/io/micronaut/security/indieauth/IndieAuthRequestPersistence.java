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

import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpResponse;
import org.jspecify.annotations.Nullable;

/**
 * Keeps the {@link IndieAuthRequest} between the login and the callback.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
interface IndieAuthRequestPersistence {

    /**
     * @param request The login request
     * @param response The redirect to the authorization endpoint
     * @param indieAuthRequest The IndieAuth request
     * @return {@code false} if the request cannot be kept, in which case nothing is written to the response
     */
    boolean persist(HttpRequest<?> request, MutableHttpResponse<?> response, IndieAuthRequest indieAuthRequest);

    /**
     * @param request The callback request
     * @return The IndieAuth request, or {@code null} if none was persisted or it is not valid
     */
    @Nullable
    IndieAuthRequest retrieve(HttpRequest<?> request);
}
