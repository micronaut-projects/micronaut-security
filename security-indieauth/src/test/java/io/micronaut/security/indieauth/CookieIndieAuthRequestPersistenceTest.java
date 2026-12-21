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

import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.cookie.ServerCookieEncoder;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The request cookie is written only if its {@code Set-Cookie} header, name, value and attributes, has at most
 * 4096 bytes.
 */
class CookieIndieAuthRequestPersistenceTest {

    private final CookieIndieAuthRequestPersistenceConfiguration configuration = new CookieIndieAuthRequestPersistenceConfiguration();
    private final CookieIndieAuthRequestPersistence persistence = new CookieIndieAuthRequestPersistence(configuration);

    @Test
    void cookieOfExactlyTheLimitIsWritten() {
        MutableHttpResponse<?> response = HttpResponse.status(HttpStatus.FOUND);

        assertTrue(persistence.persist(HttpRequest.GET("/"), response, requestWithCookieOf(4096)));
        List<String> headers = response.getHeaders().getAll(HttpHeaders.SET_COOKIE);
        assertEquals(1, headers.size());
        assertEquals(4096, headers.getFirst().length());
    }

    @Test
    void cookieOneByteOverTheLimitIsNotWritten() {
        MutableHttpResponse<?> response = HttpResponse.status(HttpStatus.FOUND);

        assertFalse(persistence.persist(HttpRequest.GET("/"), response, requestWithCookieOf(4097)));
        assertTrue(response.getHeaders().getAll(HttpHeaders.SET_COOKIE).isEmpty());
    }

    /**
     * @return A request whose cookie has a {@code Set-Cookie} header of exactly {@code size} bytes
     */
    private IndieAuthRequest requestWithCookieOf(int size) {
        int overhead = header("").length();
        for (int me = 1; me < IndieAuthUrls.MAX_LENGTH; me++) {
            for (int endpoint = 1; endpoint < 8; endpoint++) {
                IndieAuthRequest request = new IndieAuthRequest(URI.create("https://alice.example/" + "a".repeat(me)),
                    URI.create("https://auth.example/" + "b".repeat(1000 + endpoint)), "https://auth.example/");
                if (overhead + request.encode().length() == size) {
                    assertEquals(size, header(request.encode()).length());
                    return request;
                }
            }
        }
        throw new IllegalStateException("no request with a cookie of " + size + " bytes");
    }

    private String header(String value) {
        Cookie cookie = Cookie.of(configuration.getCookieName(), value);
        cookie.configure(configuration, false);
        return ServerCookieEncoder.INSTANCE.encode(cookie).getFirst();
    }
}
