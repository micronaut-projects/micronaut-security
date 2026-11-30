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

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.PkceChallenge;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.PkceFactory;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.TestInstance;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * IndieAuth fails closed when state, PKCE or the request persistence are not available.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IndieAuthPrerequisitesTest {

    private static final String PKCE_FACTORY = "indieauth-test.pkce-factory";

    private IndieWeb web;

    @BeforeAll
    void start() {
        web = new IndieWeb();
    }

    @AfterAll
    void stop() {
        web.close();
    }

    @BeforeEach
    void reset() {
        web.reset();
        web.profileWithMetadata("/alice/", web.authServer("/as/"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "micronaut.security.oauth2.state.enabled",
        "micronaut.security.oauth2.pkce.enabled",
        "micronaut.security.indieauth.persistence"})
    void loginAndCallbackFailClosed(String property) {
        Object value = property.endsWith("persistence") ? "database" : false;
        try (IndieAuthApp app = new IndieAuthApp(Map.of(property, value))) {
            HttpResponse<?> login = app.login(web.url("/alice/"));
            assertEquals(HttpStatus.SEE_OTHER, login.status());
            assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(login));
            HttpResponse<?> callback = app.exchange(HttpRequest.GET("/oauth/callback/indieauth?code=abc&state=xyz"));
            assertEquals(HttpStatus.SEE_OTHER, callback.status());
            assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(callback));
            assertFalse(IndieAuthApp.isLoggedIn(callback));
        }
        assertEquals(0, web.requests("GET /alice/"));
    }

    @Test
    void secureRequestCookieWhenConfigured() {
        try (IndieAuthApp app = new IndieAuthApp(Map.of("micronaut.security.indieauth.cookie.cookie-secure", true))) {
            String setCookie = IndieAuthLoginTest.requestCookieHeader(app.login(web.url("/alice/")));
            assertTrue(setCookie.contains("Secure"), setCookie);
            assertTrue(setCookie.toLowerCase(java.util.Locale.ROOT).contains("httponly"), setCookie);
        }
    }

    @Test
    void clientIdWithoutPathGetsTheRootPath() {
        try (IndieAuthApp app = new IndieAuthApp(Map.of("micronaut.security.indieauth.client-id", "https://app.example"))) {
            HttpResponse<?> login = app.login(web.url("/alice/"));
            assertEquals(HttpStatus.FOUND, login.status());
            assertEquals("https://app.example/", IndieAuthApp.query(IndieAuthApp.location(login)).get("client_id"));
        }
    }

    @Test
    void loginFailsWithoutAnS256Challenge() {
        try (IndieAuthApp app = new IndieAuthApp(Map.of(PKCE_FACTORY, "none"))) {
            HttpResponse<?> login = app.login(web.url("/alice/"));
            assertEquals(HttpStatus.SEE_OTHER, login.status());
            assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(login));
        }
    }

    @Requires(property = PKCE_FACTORY, value = "none")
    @Replaces(PkceFactory.class)
    @Singleton
    static class NoPkceFactory implements PkceFactory {
        @Override
        public Optional<PkceChallenge> buildChallenge(HttpRequest<?> request, MutableHttpResponse<?> response, @Nullable List<String> supportedChallengeMethods) {
            return Optional.empty();
        }
    }
}
