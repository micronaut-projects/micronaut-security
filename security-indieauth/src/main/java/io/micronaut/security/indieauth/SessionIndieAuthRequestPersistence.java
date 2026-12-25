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
import io.micronaut.session.Session;
import io.micronaut.session.SessionStore;
import io.micronaut.session.http.SessionForRequest;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

/**
 * Keeps the {@link IndieAuthRequest} in the HTTP session, and removes it when the callback reads it.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
@Requires(property = IndieAuthConfiguration.PREFIX + ".persistence", value = IndieAuthConfiguration.PERSISTENCE_SESSION)
@Requires(beans = SessionStore.class)
final class SessionIndieAuthRequestPersistence implements IndieAuthRequestPersistence {

    private static final String SESSION_KEY = "indieauthRequest";

    private final SessionStore<Session> sessionStore;

    SessionIndieAuthRequestPersistence(SessionStore<Session> sessionStore) {
        this.sessionStore = sessionStore;
    }

    @Override
    public boolean persist(HttpRequest<?> request, MutableHttpResponse<?> response, IndieAuthRequest indieAuthRequest) {
        Session session = SessionForRequest.find(request)
            .orElseGet(() -> SessionForRequest.create(sessionStore, request));
        session.put(SESSION_KEY, indieAuthRequest.encode());
        return true;
    }

    @Override
    public @Nullable IndieAuthRequest retrieve(HttpRequest<?> request) {
        return SessionForRequest.find(request)
            .map(session -> {
                String value = session.get(SESSION_KEY, String.class).orElse(null);
                session.remove(SESSION_KEY);
                return IndieAuthRequest.decode(value);
            })
            .orElse(null);
    }
}
