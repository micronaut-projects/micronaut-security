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
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.security.authentication.Authentication;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The login redirect (section 5.2) and a complete sign-in.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IndieAuthLoginTest {

    private IndieWeb web;
    private IndieAuthApp app;
    private IndieWeb.AuthServer authServer;

    @BeforeAll
    void start() {
        web = new IndieWeb();
        app = new IndieAuthApp(Map.of("micronaut.security.indieauth.scopes", "profile,email",
            "micronaut.application.name", "indieauth-test-app"));
    }

    @AfterAll
    void stop() {
        app.close();
        web.close();
    }

    @BeforeEach
    void reset() {
        web.reset();
        app.events.reset();
        authServer = web.authServer("/as/");
        web.profileWithMetadata("/alice/", authServer);
    }

    @Test
    void authorizationRequestCarriesPkceStateMeAndClient() {
        HttpResponse<?> response = app.login(web.url("/alice/"));

        assertEquals(HttpStatus.FOUND, response.status());
        assertEquals("no-store", response.getHeaders().get(HttpHeaders.CACHE_CONTROL));
        String location = IndieAuthApp.location(response);
        assertTrue(location.startsWith(authServer.authorizationEndpoint() + "?"), location);
        Map<String, String> query = IndieAuthApp.query(location);
        assertEquals("code", query.get("response_type"));
        assertEquals(IndieAuthApp.CLIENT_ID, query.get("client_id"));
        assertEquals(app.callbackUrl(), query.get("redirect_uri"));
        assertEquals(web.url("/alice/"), query.get("me"));
        assertEquals("S256", query.get("code_challenge_method"));
        assertNotNull(query.get("code_challenge"));
        assertNotNull(query.get("state"));
        assertEquals("profile email", query.get("scope"));
        assertNotNull(response.getCookies().get("OAUTH2_STATE"));
        assertNotNull(response.getCookies().get("OAUTH2_PKCE"));
        assertNotNull(response.getCookies().get("INDIEAUTH_REQUEST"));
        String setCookie = requestCookieHeader(response);
        assertTrue(setCookie.toLowerCase(java.util.Locale.ROOT).contains("httponly"), setCookie);
        assertTrue(setCookie.contains("Path=/"), setCookie);
        assertTrue(setCookie.contains("Max-Age=300"), setCookie);
        // a strict cookie would not be sent with the cross-site redirect back from the authorization server
        assertFalse(setCookie.contains("SameSite=Strict"), setCookie);
    }

    static String requestCookieHeader(HttpResponse<?> response) {
        return response.getHeaders().getAll(HttpHeaders.SET_COOKIE).stream()
            .filter(header -> header.startsWith("INDIEAUTH_REQUEST="))
            .findFirst()
            .orElseThrow();
    }

    @Test
    void hostOnlyProfileUrlIsCanonicalized() {
        // the scheme defaults to https and the path to /, which the test web does not serve, so discovery fails
        HttpResponse<?> response = app.login("Example.Invalid");
        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
    }

    @Test
    void completeSignIn() {
        authServer.profile = Map.of("name", "Alice", "url", "https://alice.example/", "photo", "https://alice.example/a.jpg",
            "email", "alice@example.com", "nickname", "al", "age", 3);

        HttpResponse<?> response = signIn(web.url("/alice/"));

        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_SUCCESS, IndieAuthApp.location(response));
        assertTrue(IndieAuthApp.isLoggedIn(response));
        assertEquals(1, app.events.successes.size());
        Authentication authentication = app.events.successes.getFirst();
        assertEquals(web.url("/alice/"), authentication.getName());
        assertTrue(authentication.getRoles().isEmpty());
        assertEquals("indieauth", authentication.getAttributes().get("oauth2Provider"));
        assertEquals(web.url("/alice/"), authentication.getAttributes().get("me"));
        assertEquals(authServer.issuer(), authentication.getAttributes().get("issuer"));
        assertEquals(Map.of("name", "Alice", "url", "https://alice.example/", "photo", "https://alice.example/a.jpg",
            "email", "alice@example.com"), authentication.getAttributes().get("profile"));
        // the issuer attribute does not replace the iss claim of the token the application issues
        Map<String, Object> claims = jwtClaims(response.getCookies().get(IndieAuthApp.JWT_COOKIE).getValue());
        assertEquals("indieauth-test-app", claims.get("iss"));
        assertEquals(authServer.issuer(), claims.get("issuer"));
        assertEquals(web.url("/alice/"), claims.get("sub"));
        // the code was redeemed at the authorization endpoint with the verifier and the application's redirect URI
        assertEquals("authorization_code", authServer.lastRedemption.get("grant_type"));
        assertEquals(app.callbackUrl(), authServer.lastRedemption.get("redirect_uri"));
        assertEquals(IndieAuthApp.CLIENT_ID, authServer.lastRedemption.get("client_id"));
    }

    @Test
    void profileWithoutKnownPropertiesIsNotAnAttribute() {
        authServer.profile = Map.of("nickname", "al");
        HttpResponse<?> response = signIn(web.url("/alice/"));
        assertTrue(IndieAuthApp.isLoggedIn(response));
        assertFalse(app.events.successes.getFirst().getAttributes().containsKey("profile"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "ftp://example.com/", "https://user@example.com/", "https://example.com/#me",
        "https://127.0.0.1/", "https://[::1]/", "https://example.com/a/../b"})
    void invalidProfileUrlRedirectsToTheFailureUrlWithoutEvent(String me) {
        HttpResponse<?> response = app.login(me);
        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
        assertTrue(app.events.failures.isEmpty(), "no LoginFailedEvent before the redirect");
    }

    @Test
    void loginStartedByAnotherSiteIsRefused() {
        // a page of another site cannot sign its visitor in with a profile URL it chose
        HttpResponse<?> response = app.exchange(io.micronaut.http.HttpRequest.GET(
            io.micronaut.http.uri.UriBuilder.of("/oauth/login/indieauth").queryParam("me", web.url("/alice/")).build())
            .header("Sec-Fetch-Site", "cross-site"));
        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
        assertEquals(0, web.requests("GET /alice/"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"same-origin", "same-site", "none"})
    void loginStartedByTheApplicationOrTheUserIsAccepted(String site) {
        HttpResponse<?> response = app.exchange(io.micronaut.http.HttpRequest.GET(
            io.micronaut.http.uri.UriBuilder.of("/oauth/login/indieauth").queryParam("me", web.url("/alice/")).build())
            .header("Sec-Fetch-Site", site));
        assertEquals(HttpStatus.FOUND, response.status());
    }

    @Test
    void missingProfileUrlRedirectsToTheFailureUrl() {
        HttpResponse<?> response = app.login(null);
        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
    }

    @Test
    void unreachableProfileRedirectsToTheFailureUrl() {
        HttpResponse<?> response = app.login(web.url("/nobody/"));
        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
        assertTrue(app.events.failures.isEmpty());
        assertEquals(1, web.requests("GET /nobody/"));
    }

    private Map<String, Object> jwtClaims(String jwt) {
        byte[] payload = java.util.Base64.getUrlDecoder().decode(jwt.split("\\.")[1]);
        try {
            return app.server.getApplicationContext().getBean(io.micronaut.json.JsonMapper.class)
                .readValue(payload, io.micronaut.core.type.Argument.mapOf(String.class, Object.class));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private HttpResponse<?> signIn(String me) {
        HttpResponse<?> login = app.login(me);
        assertEquals(HttpStatus.FOUND, login.status());
        List<Cookie> cookies = IndieAuthApp.cookies(login);
        HttpResponse<?> authorization = authServer.authorizeResponse(io.micronaut.http.HttpRequest.GET(IndieAuthApp.location(login)));
        return app.callback(IndieAuthApp.location(authorization), cookies);
    }
}
