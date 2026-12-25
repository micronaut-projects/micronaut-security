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
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.cookie.ServerCookieEncoder;
import io.micronaut.security.oauth2.endpoint.authorization.CookiePersistence;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

import java.nio.charset.StandardCharsets;

/**
 * Keeps the {@link IndieAuthRequest} in a cookie.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
@Requires(beans = CookieIndieAuthRequestPersistenceConfiguration.class)
final class CookieIndieAuthRequestPersistence extends CookiePersistence implements IndieAuthRequestPersistence {

    /**
     * The size of a cookie, name, value and attributes, that browsers must at least support (RFC 6265, section 6.1).
     */
    static final int MAX_COOKIE_BYTES = 4096;

    CookieIndieAuthRequestPersistence(CookieIndieAuthRequestPersistenceConfiguration configuration) {
        super(configuration);
    }

    /**
     * Keeps the request unless the {@code Set-Cookie} header would be longer than {@value #MAX_COOKIE_BYTES} bytes.
     * Browsers discard a larger cookie, and the callback would then fail after the user has authorized the
     * application.
     */
    @Override
    public boolean persist(HttpRequest<?> request, MutableHttpResponse<?> response, IndieAuthRequest indieAuthRequest) {
        Cookie cookie = Cookie.of(cookieConfiguration.getCookieName(), indieAuthRequest.encode());
        cookie.configure(cookieConfiguration, request.isSecure());
        if (size(cookie) > MAX_COOKIE_BYTES) {
            return false;
        }
        response.cookie(cookie);
        return true;
    }

    /**
     * @param cookie A cookie
     * @return The size in bytes of the {@code Set-Cookie} header value: name, value and attributes
     */
    static int size(Cookie cookie) {
        return ServerCookieEncoder.INSTANCE.encode(cookie).getFirst().getBytes(StandardCharsets.UTF_8).length;
    }

    @Override
    public @Nullable IndieAuthRequest retrieve(HttpRequest<?> request) {
        return IndieAuthRequest.decode(retrieveValue(request).orElse(null));
    }
}
