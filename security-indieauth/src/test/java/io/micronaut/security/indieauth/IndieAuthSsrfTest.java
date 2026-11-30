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
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.net.URI;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Requests to user supplied URLs must not reach internal addresses.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IndieAuthSsrfTest {

    private static final String VALIDATOR = "indieauth-test.validator";

    private IndieWeb web;
    private IndieWeb.AuthServer authServer;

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
        authServer = web.authServer("/as/");
        web.profileWithMetadata("/alice/", authServer);
    }

    private static void assertLoginFailed(HttpResponse<?> response) {
        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
    }

    @Test
    void httpProfileUrlsAreRejectedByDefault() {
        try (IndieAuthApp app = new IndieAuthApp(Map.of(
            "micronaut.security.indieauth.allow-http", IndieAuthApp.REMOVE,
            "micronaut.security.indieauth.allow-private-addresses", IndieAuthApp.REMOVE))) {
            assertLoginFailed(app.login(web.url("/alice/")));
        }
        assertEquals(0, web.requests("GET /alice/"));
    }

    @Test
    void localhostIsRejectedByTheDefaultValidator() {
        try (IndieAuthApp app = new IndieAuthApp(Map.of("micronaut.security.indieauth.allow-private-addresses", false))) {
            assertLoginFailed(app.login(web.url("/alice/")));
        }
        assertEquals(0, web.requests("GET /alice/"));
    }

    @Test
    void addressResolverRejectsNamesThatResolveToLoopback() {
        // the validator accepts every URL, so only the address resolver of the HTTP client stops the request
        try (IndieAuthApp app = new IndieAuthApp(Map.of(
            "micronaut.security.indieauth.allow-private-addresses", false,
            VALIDATOR, "permissive"))) {
            assertLoginFailed(app.login(web.url("/alice/")));
        }
        assertEquals(0, web.requests("GET /alice/"));
    }

    @Test
    void addressResolverAllowsLoopbackWhenPrivateAddressesAreAllowed() {
        try (IndieAuthApp app = new IndieAuthApp(Map.of(VALIDATOR, "permissive"))) {
            assertEquals(HttpStatus.FOUND, app.login(web.url("/alice/")).status());
        }
    }

    @Test
    void redirectToABlockedUrlIsNotFollowed() {
        web.redirect("/redirecting/", web.url("/internal/alice/"));
        web.profileWithMetadata("/internal/alice/", authServer);
        try (IndieAuthApp app = new IndieAuthApp(Map.of(VALIDATOR, "internal"))) {
            assertLoginFailed(app.login(web.url("/redirecting/")));
        }
        assertEquals(1, web.requests("GET /redirecting/"));
        assertEquals(0, web.requests("GET /internal/alice/"));
    }

    @Test
    void blockedMetadataUrlIsNotRequested() {
        web.html("/alice/", "<html><head><link rel=\"indieauth-metadata\" href=\"/internal/metadata\"></head></html>");
        try (IndieAuthApp app = new IndieAuthApp(Map.of(VALIDATOR, "internal"))) {
            assertLoginFailed(app.login(web.url("/alice/")));
        }
        assertEquals(0, web.requests("GET /internal/metadata"));
    }

    @Test
    void redemptionIsNotSentToABlockedEndpointOfATamperedRequest() {
        // the request cookie is unsigned: the redemption POST must still go through the validator
        IndieWeb.AuthServer authServer = web.authServer("/as/");
        web.profileWithMetadata("/alice/", authServer);
        web.route("POST", "/internal/auth", (request, form) -> reactor.core.publisher.Mono.just(HttpResponse.ok()));
        try (IndieAuthApp app = new IndieAuthApp(Map.of(VALIDATOR, "internal"))) {
            HttpResponse<?> login = app.login(web.url("/alice/"));
            assertEquals(HttpStatus.FOUND, login.status());
            java.util.List<io.micronaut.http.cookie.Cookie> cookies = new java.util.ArrayList<>(IndieAuthApp.cookies(login).stream()
                .filter(cookie -> !cookie.getName().equals("INDIEAUTH_REQUEST")).toList());
            cookies.add(io.micronaut.http.cookie.Cookie.of("INDIEAUTH_REQUEST", new IndieAuthRequest(URI.create(web.url("/alice/")),
                URI.create(web.url("/internal/auth")), authServer.issuer()).encode()));
            String callback = IndieAuthApp.location(authServer.authorizeResponse(io.micronaut.http.HttpRequest.GET(IndieAuthApp.location(login))));
            HttpResponse<?> response = app.callback(callback, cookies);
            assertLoginFailed(response);
            assertFalse(IndieAuthApp.isLoggedIn(response));
        }
        assertEquals(0, web.requests("POST /internal/auth"));
    }

    @Test
    void blockedAuthorizationEndpointIsRefused() {
        web.html("/alice/", "<html><head><link rel=\"authorization_endpoint\" href=\"/internal/auth\"></head></html>");
        try (IndieAuthApp app = new IndieAuthApp(Map.of(VALIDATOR, "internal"))) {
            assertLoginFailed(app.login(web.url("/alice/")));
        }
    }

    @Requires(property = VALIDATOR, value = "permissive")
    @Replaces(IndieAuthUrlValidator.class)
    @Singleton
    static class PermissiveUrlValidator implements IndieAuthUrlValidator {
        @Override
        public boolean isAllowed(URI url) {
            return true;
        }
    }

    @Requires(property = VALIDATOR, value = "internal")
    @Replaces(IndieAuthUrlValidator.class)
    @Singleton
    static class InternalPathUrlValidator implements IndieAuthUrlValidator {
        @Override
        public boolean isAllowed(URI url) {
            return !url.getPath().startsWith("/internal/");
        }
    }
}
