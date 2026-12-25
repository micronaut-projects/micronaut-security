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
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.cookie.Cookie;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.net.URI;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * In cookie persistence, the login is refused before the redirect when the request cookie would be larger than
 * browsers keep, because the callback would otherwise fail after the user authorized the application. The HTTP
 * session has no such limit.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IndieAuthRequestCookieSizeTest {

    private static final String COOKIE = "INDIEAUTH_REQUEST";
    private static final String AUTHENTICATION = "micronaut.security.authentication";

    private IndieWeb web;
    private IndieAuthApp cookieApp;
    private IndieAuthApp sessionApp;
    private IndieWeb.AuthServer authServer;
    /** The longest profile path whose request cookie fits, and the shortest one whose cookie does not. */
    private String fits;
    private String tooLong;

    @BeforeAll
    void start() {
        web = new IndieWeb();
        // with such long URLs, the JSON Web Token of the cookie authentication mode would itself exceed 4096 bytes
        cookieApp = new IndieAuthApp(Map.of(AUTHENTICATION, "session"));
        sessionApp = new IndieAuthApp(Map.of(AUTHENTICATION, "session", "micronaut.security.indieauth.persistence", "session"));
        // a long authorization server URL counts twice, as the authorization endpoint and as the issuer
        authServer = web.authServer("/as" + "b".repeat(900) + "/");
        web.profileWithMetadata("/alice/", authServer);
        // the Set-Cookie header is the cookie value plus a fixed overhead: the name and the attributes
        String header = IndieAuthLoginTest.requestCookieHeader(cookieApp.login(web.url("/alice/")));
        int overhead = header.length() - cookieValueLength("/alice/");
        int length = 1;
        while (overhead + cookieValueLength(profilePath(length + 1)) <= CookieIndieAuthRequestPersistence.MAX_COOKIE_BYTES) {
            length++;
        }
        fits = profilePath(length);
        tooLong = profilePath(length + 1);
        web.profileWithMetadata(fits, authServer);
        web.profileWithMetadata(tooLong, authServer);
    }

    @AfterAll
    void stop() {
        sessionApp.close();
        cookieApp.close();
        web.close();
    }

    @Test
    void largestCookieThatFitsIsKeptAndSignsIn() {
        assertTrue(web.url(fits).length() <= IndieAuthUrls.MAX_LENGTH, "the profile URL is valid");
        HttpResponse<?> login = cookieApp.login(web.url(fits));

        assertEquals(HttpStatus.FOUND, login.status());
        int size = IndieAuthLoginTest.requestCookieHeader(login).length();
        assertTrue(size <= CookieIndieAuthRequestPersistence.MAX_COOKIE_BYTES, "Set-Cookie header of " + size + " bytes");
        assertTrue(size >= CookieIndieAuthRequestPersistence.MAX_COOKIE_BYTES - 1, "Set-Cookie header of " + size + " bytes");
        assertSignedIn(callback(cookieApp, login));
    }

    @Test
    void cookieOneByteTooLargeRefusesTheLoginBeforeTheRedirect() {
        assertTrue(web.url(tooLong).length() <= IndieAuthUrls.MAX_LENGTH, "the profile URL is valid");
        HttpResponse<?> login = cookieApp.login(web.url(tooLong));

        assertEquals(HttpStatus.SEE_OTHER, login.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(login));
        assertNull(login.getCookies().get(COOKIE));
        assertNull(login.getCookies().get("OAUTH2_STATE"));
        assertNull(login.getCookies().get("OAUTH2_PKCE"));
    }

    @Test
    void sessionPersistenceIsNotLimitedByTheCookieSize() {
        HttpResponse<?> login = sessionApp.login(web.url(tooLong));

        assertEquals(HttpStatus.FOUND, login.status());
        assertSignedIn(callback(sessionApp, login));
    }

    private HttpResponse<?> callback(IndieAuthApp app, HttpResponse<?> login) {
        List<Cookie> cookies = IndieAuthApp.cookies(login);
        String callback = IndieAuthApp.location(authServer.authorizeResponse(HttpRequest.GET(IndieAuthApp.location(login))));
        return app.callback(callback, cookies);
    }

    private static void assertSignedIn(HttpResponse<?> callback) {
        assertEquals(HttpStatus.SEE_OTHER, callback.status());
        assertEquals(IndieAuthApp.LOGIN_SUCCESS, IndieAuthApp.location(callback));
    }

    private int cookieValueLength(String profilePath) {
        return new IndieAuthRequest(URI.create(web.url(profilePath)), URI.create(authServer.authorizationEndpoint()), authServer.issuer())
            .encode().length();
    }

    private static String profilePath(int length) {
        return "/p" + "a".repeat(length) + "/";
    }
}
