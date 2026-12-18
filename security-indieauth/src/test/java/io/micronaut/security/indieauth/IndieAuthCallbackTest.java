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
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.uri.UriBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The callback (sections 5.2.1, 5.3 and 5.4): accepted and rejected authorization responses.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IndieAuthCallbackTest {

    private IndieWeb web;
    private IndieAuthApp app;
    private IndieWeb.AuthServer authServer;
    private IndieWeb.AuthServer otherServer;

    @BeforeAll
    void start() {
        web = new IndieWeb();
        app = new IndieAuthApp(Map.of());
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
        otherServer = web.authServer("/other/");
        web.profileWithMetadata("/alice/", authServer);
        web.profileWithMetadata("/alice/blog/", authServer);
        web.profileWithMetadata("/mallory/", otherServer);
    }

    /**
     * The login response, its cookies, and the redirect of the authorization server back to the application.
     */
    private record Flow(List<Cookie> cookies, String callback) {
        Map<String, String> query() {
            return IndieAuthApp.query(callback);
        }

        Flow withQuery(Map<String, String> query) {
            UriBuilder builder = UriBuilder.of(URI.create(callback).getRawPath());
            query.forEach(builder::queryParam);
            return new Flow(cookies, builder.build().toString());
        }

        Flow withCookie(Cookie cookie) {
            List<Cookie> replaced = new ArrayList<>(cookies.stream().filter(c -> !c.getName().equals(cookie.getName())).toList());
            replaced.add(cookie);
            return new Flow(replaced, callback);
        }

        Flow withoutCookie(String name) {
            return new Flow(cookies.stream().filter(c -> !c.getName().equals(name)).toList(), callback);
        }
    }

    private Flow start(String me, IndieWeb.AuthServer server) {
        HttpResponse<?> login = app.login(web.url(me));
        assertEquals(HttpStatus.FOUND, login.status());
        HttpResponse<?> authorization = server.authorizeResponse(HttpRequest.GET(IndieAuthApp.location(login)));
        return new Flow(IndieAuthApp.cookies(login), IndieAuthApp.location(authorization));
    }

    private HttpResponse<?> finish(Flow flow) {
        return app.callback(flow.callback(), flow.cookies());
    }

    private void assertLoginFailed(HttpResponse<?> response) {
        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
        assertFalse(IndieAuthApp.isLoggedIn(response));
        assertTrue(app.events.successes.isEmpty());
        assertEquals(1, app.events.failures.size(), "a rejected callback publishes a LoginFailedEvent");
    }

    @Test
    void acceptedCallback() {
        HttpResponse<?> response = finish(start("/alice/", authServer));
        assertTrue(IndieAuthApp.isLoggedIn(response));
        assertEquals(web.url("/alice/"), app.events.successes.getFirst().getName());
    }

    @Test
    void formPostCallbackIsAccepted() {
        Flow flow = start("/alice/", authServer);
        MutableHttpRequest<?> request = HttpRequest.POST(URI.create(flow.callback()).getRawPath(), flow.query())
            .contentType(MediaType.APPLICATION_FORM_URLENCODED_TYPE);
        flow.cookies().forEach(request::cookie);
        assertTrue(IndieAuthApp.isLoggedIn(app.exchange(request)));
    }

    @Test
    void forgedStateIsRejected() {
        Flow flow = start("/alice/", authServer);
        Map<String, String> query = new java.util.HashMap<>(flow.query());
        query.put("state", "eyJub25jZSI6ImZvcmdlZCJ9");
        assertLoginFailed(finish(flow.withQuery(query)));
    }

    @Test
    void stateThatIsNotBase64IsRejected() {
        Flow flow = start("/alice/", authServer);
        Map<String, String> query = new java.util.HashMap<>(flow.query());
        query.put("state", "%%%");
        assertLoginFailed(finish(flow.withQuery(query)));
    }

    @Test
    void missingStateIsRejected() {
        Flow flow = start("/alice/", authServer);
        Map<String, String> query = new java.util.HashMap<>(flow.query());
        query.remove("state");
        assertLoginFailed(finish(flow.withQuery(query)));
    }

    @Test
    void missingStateCookieIsRejected() {
        assertLoginFailed(finish(start("/alice/", authServer).withoutCookie("OAUTH2_STATE")));
    }

    @Test
    void missingCodeIsRejected() {
        Flow flow = start("/alice/", authServer);
        Map<String, String> query = new java.util.HashMap<>(flow.query());
        query.remove("code");
        assertLoginFailed(finish(flow.withQuery(query)));
    }

    @Test
    void missingIssIsRejected() {
        Flow flow = start("/alice/", authServer);
        Map<String, String> query = new java.util.HashMap<>(flow.query());
        query.remove("iss");
        assertLoginFailed(finish(flow.withQuery(query)));
        assertTrue(authServer.lastRedemption.isEmpty(), "the code must not be redeemed");
    }

    @Test
    void wrongIssIsRejected() {
        Flow flow = start("/alice/", authServer);
        Map<String, String> query = new java.util.HashMap<>(flow.query());
        query.put("iss", otherServer.issuer());
        assertLoginFailed(finish(flow.withQuery(query)));
        assertTrue(authServer.lastRedemption.isEmpty(), "the code must not be redeemed");
    }

    @Test
    void wrongCodeVerifierIsRejected() {
        assertLoginFailed(finish(start("/alice/", authServer).withCookie(Cookie.of("OAUTH2_PKCE", "another-verifier"))));
        assertEquals("another-verifier", authServer.lastRedemption.get("code_verifier"));
    }

    @Test
    void missingCodeVerifierIsRejected() {
        assertLoginFailed(finish(start("/alice/", authServer).withoutCookie("OAUTH2_PKCE")));
        assertTrue(authServer.lastRedemption.isEmpty(), "the code must not be redeemed");
    }

    @Test
    void missingIndieAuthRequestIsRejected() {
        assertLoginFailed(finish(start("/alice/", authServer).withoutCookie("INDIEAUTH_REQUEST")));
    }

    @Test
    void invalidIndieAuthRequestIsRejected() {
        assertLoginFailed(finish(start("/alice/", authServer).withCookie(Cookie.of("INDIEAUTH_REQUEST", "not-a-request"))));
    }

    @Test
    void errorCallbackRedirectsToTheFailureUrl() {
        Flow flow = start("/alice/", authServer);
        MutableHttpRequest<?> request = HttpRequest.GET(UriBuilder.of("/oauth/callback/indieauth")
            .queryParam("error", "access_denied")
            .queryParam("state", flow.query().get("state"))
            .build())
            .accept(MediaType.TEXT_HTML_TYPE);
        flow.cookies().forEach(request::cookie);
        HttpResponse<?> response = app.exchange(request);
        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, response.getHeaders().get(HttpHeaders.LOCATION));
        assertFalse(IndieAuthApp.isLoggedIn(response));
    }

    @Test
    void redemptionThatIsNotJsonIsRejected() {
        authServer.redemptionBody = "<html>no</html>";
        assertLoginFailed(finish(start("/alice/", authServer)));
    }

    @Test
    void redirectingRedemptionIsRejected() {
        web.route("POST", "/as/auth", (request, form) -> reactor.core.publisher.Mono.just(
            HttpResponse.status(HttpStatus.TEMPORARY_REDIRECT).header(HttpHeaders.LOCATION, otherServer.authorizationEndpoint())));
        assertLoginFailed(finish(start("/alice/", authServer)));
        assertEquals(0, web.requests("POST /other/auth"));
    }

    @Test
    void redemptionWithoutMeIsRejected() {
        authServer.redemptionBody = "{\"profile\":{\"name\":\"Alice\"}}";
        assertLoginFailed(finish(start("/alice/", authServer)));
    }

    @Test
    void redemptionWithAnInvalidMeIsRejected() {
        authServer.me = "https://alice.example/#me";
        assertLoginFailed(finish(start("/alice/", authServer)));
    }

    @Test
    void redemptionWithAMeWithoutSchemeIsRejected() {
        authServer.me = "alice.example";
        assertLoginFailed(finish(start("/alice/", authServer)));
    }

    @Test
    void returnedMeThatDeclaresTheSameAuthorizationServerIsAccepted() {
        // section 5.4: the profile URL may change, as long as it declares the same authorization endpoint
        authServer.me = web.url("/alice/blog/");
        HttpResponse<?> response = finish(start("/alice/", authServer));
        assertTrue(IndieAuthApp.isLoggedIn(response));
        assertEquals(web.url("/alice/blog/"), app.events.successes.getFirst().getName());
    }

    @Test
    void returnedMeThatDeclaresAnotherAuthorizationServerIsRejected() {
        authServer.me = web.url("/mallory/");
        assertLoginFailed(finish(start("/alice/", authServer)));
    }

    @Test
    void legacyServerSignInHasNoIssuer() {
        web.html("/legacy-alice/", "<html><head><link rel=\"authorization_endpoint\" href=\"/as/auth\"></head></html>");
        // a legacy server sends no iss, and an iss it sends anyway is ignored
        HttpResponse<?> response = finish(start("/legacy-alice/", authServer));
        assertTrue(IndieAuthApp.isLoggedIn(response));
        assertFalse(app.events.successes.getFirst().getAttributes().containsKey("issuer"));
    }

    @Test
    void returnedMeThatDeclaresAnotherLegacyAuthorizationEndpointIsRejected() {
        web.html("/legacy-alice/", "<html><head><link rel=\"authorization_endpoint\" href=\"/as/auth\"></head></html>");
        web.html("/legacy-mallory/", "<html><head><link rel=\"authorization_endpoint\" href=\"/other/auth\"></head></html>");
        authServer.me = web.url("/legacy-mallory/");
        assertLoginFailed(finish(start("/legacy-alice/", authServer)));
    }

    @Test
    void returnedMeWithTheSameEndpointButAnotherIssuerIsRejected() {
        web.json("/alt/metadata", "{\"issuer\":\"" + web.url("/alt/") + "\",\"authorization_endpoint\":\""
            + authServer.authorizationEndpoint() + "\",\"code_challenge_methods_supported\":[\"S256\"]}");
        web.html("/alice/alt/", "<html><head><link rel=\"indieauth-metadata\" href=\"/alt/metadata\"></head></html>");
        authServer.me = web.url("/alice/alt/");
        assertLoginFailed(finish(start("/alice/", authServer)));
    }

    @Test
    void returnedMeThatCannotBeDiscoveredIsRejected() {
        authServer.me = web.url("/nobody/");
        assertLoginFailed(finish(start("/alice/", authServer)));
    }

    @Test
    void requestWithoutIssuerStillChecksTheIssOfTheDiscoveredServer() {
        Flow flow = start("/alice/", authServer);
        Cookie withoutIssuer = Cookie.of("INDIEAUTH_REQUEST",
            new IndieAuthRequest(URI.create(web.url("/alice/")), URI.create(authServer.authorizationEndpoint()), null).encode());
        Map<String, String> query = new java.util.HashMap<>(flow.query());
        query.put("iss", otherServer.issuer());
        assertLoginFailed(finish(flow.withQuery(query).withCookie(withoutIssuer)));
    }

    @Test
    void issuerAttributeComesFromTheDiscoveredServer() {
        Flow flow = start("/alice/", authServer);
        Cookie withoutIssuer = Cookie.of("INDIEAUTH_REQUEST",
            new IndieAuthRequest(URI.create(web.url("/alice/")), URI.create(authServer.authorizationEndpoint()), null).encode());
        assertTrue(IndieAuthApp.isLoggedIn(finish(flow.withCookie(withoutIssuer))));
        assertEquals(authServer.issuer(), app.events.successes.getFirst().getAttributes().get("issuer"));
    }

    @Test
    void tamperedIndieAuthRequestCannotClaimAnotherProfile() {
        // Mallory signs in at her own server, then rewrites the request cookie so that it names Alice, and her server
        // answers that the user is Alice. The callback confirms with Alice's profile, which declares another server.
        otherServer.me = web.url("/alice/");
        Flow flow = start("/mallory/", otherServer);
        IndieAuthRequest forged = new IndieAuthRequest(URI.create(web.url("/alice/")),
            URI.create(otherServer.authorizationEndpoint()), otherServer.issuer());
        assertLoginFailed(finish(flow.withCookie(Cookie.of("INDIEAUTH_REQUEST", forged.encode()))));
        assertEquals(1, web.requests("GET /alice/"), "Alice's profile was fetched to confirm the authorization server");
    }

    @Test
    void tamperedIndieAuthRequestCannotRedirectTheRedemption() {
        // the request cookie names Mallory's authorization endpoint, which redeems any code and claims that the user is Alice
        otherServer.me = web.url("/alice/");
        otherServer.acceptAnyCode = true;
        Flow flow = start("/alice/", authServer);
        IndieAuthRequest forged = new IndieAuthRequest(URI.create(web.url("/alice/")),
            URI.create(otherServer.authorizationEndpoint()), authServer.issuer());
        assertLoginFailed(finish(flow.withCookie(Cookie.of("INDIEAUTH_REQUEST", forged.encode()))));
        // precondition, not a guarantee: the cookie is unsigned, so the code reaches the endpoint it names (when the
        // IndieAuthUrlValidator allows it, see IndieAuthSsrfTest), and the confirmation is what refuses the sign-in
        assertEquals(1, web.requests("POST /other/auth"), "Mallory's server answered that the user is Alice");
    }

    @Test
    void returnedLegacyMeForAServerWithAnIssuerIsRejected() {
        // the authorization endpoint is the same, but the returned profile URL does not confirm the issuer
        web.html("/alice/legacy/", "<html><head><link rel=\"authorization_endpoint\" href=\"/as/auth\"></head></html>");
        authServer.me = web.url("/alice/legacy/");
        assertLoginFailed(finish(start("/alice/", authServer)));
    }

    @Test
    void replayedCallbackIsRefusedByTheOneTimeCode() {
        // the cookies stay valid for their lifetime; a replayed callback is refused because the server redeems a
        // code only once (section 5.2.1)
        Flow flow = start("/alice/", authServer);
        assertTrue(IndieAuthApp.isLoggedIn(finish(flow)));
        app.events.reset();
        assertLoginFailed(finish(flow));
        assertEquals(2, web.requests("POST /as/auth"));
    }

    @Test
    void oversizedRedemptionIsRejected() {
        authServer.redemptionBody = "{\"me\":\"" + web.url("/alice/") + "\",\"padding\":\"" + "x".repeat(1024 * 1024) + "\"}";
        assertLoginFailed(finish(start("/alice/", authServer)));
    }
}
