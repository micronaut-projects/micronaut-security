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
import io.micronaut.http.MediaType;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Discovery of the authorization server (section 4.1), observed through the login redirect.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IndieAuthDiscoveryTest {

    private IndieWeb web;
    private IndieAuthApp app;
    private IndieWeb.AuthServer authServer;
    private IndieWeb.AuthServer otherServer;

    @BeforeAll
    void start() {
        web = new IndieWeb();
        app = new IndieAuthApp(Map.of(
            "micronaut.security.indieauth.max-redirects", 2,
            "micronaut.security.indieauth.max-response-size", 4096,
            "micronaut.security.indieauth.read-timeout", "1s"));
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
    }

    private String redirectsTo(String me) {
        HttpResponse<?> response = app.login(web.url(me));
        if (response.status() == HttpStatus.SEE_OTHER) {
            assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
            return null;
        }
        assertEquals(HttpStatus.FOUND, response.status());
        String location = IndieAuthApp.location(response);
        return location.substring(0, location.indexOf('?'));
    }

    private static String head(String links) {
        return "<!doctype html><html><head><title>Alice</title>" + links + "</head><body><p>Hi</p></body></html>";
    }

    @Test
    void metadataLinkElement() {
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"" + authServer.metadataUrl() + "\">"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice/"));
    }

    @Test
    void relativeMetadataLinkIsResolvedAgainstTheDocumentUrl() {
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"../as/metadata\">"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice/"));
    }

    @Test
    void linkHeaderTakesPrecedenceOverLinkElement() {
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"" + otherServer.metadataUrl() + "\">"),
            Map.of(HttpHeaders.LINK, "<" + authServer.metadataUrl() + ">; rel=\"indieauth-metadata\""));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice/"));
    }

    @Test
    void firstLinkElementWins() {
        web.html("/alice/", head("<link rel=\"me indieauth-metadata\" href=\"" + authServer.metadataUrl() + "\">"
            + "<link rel=\"indieauth-metadata\" href=\"" + otherServer.metadataUrl() + "\">"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice/"));
    }

    @Test
    void metadataTakesPrecedenceOverLegacyLinks() {
        web.html("/alice/", head("<link rel=\"authorization_endpoint\" href=\"" + otherServer.authorizationEndpoint() + "\">"
            + "<link rel=\"indieauth-metadata\" href=\"" + authServer.metadataUrl() + "\">"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice/"));
    }

    @Test
    void linksOutsideTheHeadAreIgnored() {
        web.html("/alice/", "<!doctype html><html><head><title>Alice</title></head><body>"
            + "<!-- <link rel=\"indieauth-metadata\" href=\"" + otherServer.metadataUrl() + "\"> -->"
            + "<p>comment</p><link rel=\"indieauth-metadata\" href=\"" + otherServer.metadataUrl() + "\">"
            + "<script>document.write('<link rel=\"indieauth-metadata\" href=\"" + otherServer.metadataUrl() + "\">')</script>"
            + "</body></html>");
        assertNull(redirectsTo("/alice/"));
        assertEquals(0, web.requests("GET /other/metadata"));
    }

    @Test
    void legacyAuthorizationEndpoint() {
        web.html("/alice/", head("<link rel=\"authorization_endpoint\" href=\"/as/auth\">"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice/"));
    }

    @Test
    void legacyAuthorizationEndpointInLinkHeader() {
        web.html("/alice/", head(""), Map.of(HttpHeaders.LINK, "</as/auth>; rel=authorization_endpoint"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice/"));
    }

    @Test
    void profileWithoutLinksFails() {
        web.html("/alice/", head(""));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void profileThatIsNotHtmlIsReadForLinkHeadersOnly() {
        web.json("/alice/", "{}");
        assertNull(redirectsTo("/alice/"));
        web.route("GET", "/bob/", (request, form) -> Mono.just(HttpResponse.ok("{}").contentType(MediaType.APPLICATION_JSON_TYPE)
            .header(HttpHeaders.LINK, "<" + authServer.metadataUrl() + ">; rel=\"indieauth-metadata\"")));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/bob/"));
    }

    @Test
    void issuerMustBeAPrefixOfTheMetadataUrl() {
        web.json("/bad/metadata", "{\"issuer\":\"" + web.url("/elsewhere/") + "\",\"authorization_endpoint\":\""
            + authServer.authorizationEndpoint() + "\",\"code_challenge_methods_supported\":[\"S256\"]}");
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/bad/metadata\">"));
        assertNull(redirectsTo("/alice/"));
    }

    private void metadataAt(String path, String issuer) {
        web.json(path, "{\"issuer\":\"" + issuer + "\",\"authorization_endpoint\":\""
            + authServer.authorizationEndpoint() + "\",\"code_challenge_methods_supported\":[\"S256\"]}");
    }

    @Test
    void issuerOnALookalikeHostIsRejected() {
        // http://localhost:6259 is a string prefix of http://localhost:62593/..., but another origin
        String origin = web.url("");
        metadataAt("/as/lookalike", origin.substring(0, origin.length() - 1));
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/as/lookalike\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void issuerOfASiblingPathIsRejected() {
        metadataAt("/as-evil/metadata", web.url("/as"));
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/as-evil/metadata\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void issuerWithoutTrailingSlashOrPathIsAccepted() {
        metadataAt("/as/no-slash", web.url("/as"));
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/as/no-slash\">"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice/"));
        metadataAt("/root/metadata", web.url(""));
        web.html("/bob/", head("<link rel=\"indieauth-metadata\" href=\"/root/metadata\">"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/bob/"));
    }

    @Test
    void issuerIsComparedWithTheMetadataUrlAfterRedirects() {
        web.redirect("/moved/metadata", "/as2/metadata");
        metadataAt("/as2/metadata", web.url("/as2/"));
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/moved/metadata\">"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice/"));
        // the issuer of the requested URL, served from another path after a redirect, is refused
        web.redirect("/as3/metadata", "/elsewhere/metadata");
        metadataAt("/elsewhere/metadata", web.url("/as3/"));
        web.html("/bob/", head("<link rel=\"indieauth-metadata\" href=\"/as3/metadata\">"));
        assertNull(redirectsTo("/bob/"));
    }

    @Test
    void issuerWithUserInformationIsRejected() {
        metadataAt("/as/userinfo", web.url("/as/").replace("http://", "http://user@"));
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/as/userinfo\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void issuerWithQueryIsRejected() {
        web.json("/bad/metadata", "{\"issuer\":\"" + web.url("/bad/?x=1") + "\",\"authorization_endpoint\":\""
            + authServer.authorizationEndpoint() + "\",\"code_challenge_methods_supported\":[\"S256\"]}");
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/bad/metadata\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void metadataWithoutIssuerIsRejected() {
        web.json("/bad/metadata", "{\"authorization_endpoint\":\"" + authServer.authorizationEndpoint()
            + "\",\"code_challenge_methods_supported\":[\"S256\"]}");
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/bad/metadata\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void metadataWithoutAuthorizationEndpointIsRejected() {
        web.json("/bad/metadata", "{\"issuer\":\"" + web.url("/bad/") + "\",\"code_challenge_methods_supported\":[\"S256\"]}");
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/bad/metadata\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void metadataWithoutS256IsRejected() {
        web.json("/bad/metadata", "{\"issuer\":\"" + web.url("/bad/") + "\",\"authorization_endpoint\":\""
            + authServer.authorizationEndpoint() + "\",\"code_challenge_methods_supported\":[\"plain\"]}");
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/bad/metadata\">"));
        assertNull(redirectsTo("/alice/"));
        web.json("/bad/metadata", "{\"issuer\":\"" + web.url("/bad/") + "\",\"authorization_endpoint\":\""
            + authServer.authorizationEndpoint() + "\"}");
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void metadataWithAnInvalidAuthorizationEndpointIsRejected() {
        web.json("/bad/metadata", "{\"issuer\":\"" + web.url("/bad/") + "\",\"authorization_endpoint\":\"http://a b\""
            + ",\"code_challenge_methods_supported\":[\"S256\"]}");
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/bad/metadata\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void tooLongAuthorizationEndpointIsRejected() {
        String endpoint = authServer.authorizationEndpoint() + "?padding=" + "x".repeat(IndieAuthUrls.MAX_LENGTH);
        web.json("/bad/metadata", "{\"issuer\":\"" + web.url("/bad/") + "\",\"authorization_endpoint\":\""
            + endpoint + "\",\"code_challenge_methods_supported\":[\"S256\"]}");
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/bad/metadata\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void tooLongIssuerIsRejected() {
        String issuer = web.url("/" + "x".repeat(IndieAuthUrls.MAX_LENGTH) + "/");
        web.json(issuer.substring(issuer.indexOf("/", "http://".length())) + "metadata", "{\"issuer\":\"" + issuer + "\",\"authorization_endpoint\":\""
            + authServer.authorizationEndpoint() + "\",\"code_challenge_methods_supported\":[\"S256\"]}");
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"" + issuer + "metadata\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void metadataThatIsNotJsonIsRejected() {
        web.html("/bad/metadata", "<html></html>");
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"/bad/metadata\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void invalidLinkTargetIsIgnored() {
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"http://a b/\">"));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void redirectsAreFollowedUpToTheLimit() {
        web.redirect("/alice", "/alice/1");
        web.redirect("/alice/1", web.url("/alice/2"));
        web.html("/alice/2", head("<link rel=\"indieauth-metadata\" href=\"" + authServer.metadataUrl() + "\">"));
        assertEquals(authServer.authorizationEndpoint(), redirectsTo("/alice"));
    }

    @Test
    void redirectsBeyondTheLimitFail() {
        web.redirect("/alice", "/alice/1");
        web.redirect("/alice/1", "/alice/2");
        web.redirect("/alice/2", "/alice/3");
        web.html("/alice/3", head("<link rel=\"indieauth-metadata\" href=\"" + authServer.metadataUrl() + "\">"));
        assertNull(redirectsTo("/alice"));
        assertEquals(0, web.requests("GET /alice/3"));
    }

    @Test
    void redirectLoopFails() {
        web.redirect("/loop/", "/loop/");
        assertNull(redirectsTo("/loop/"));
        assertEquals(3, web.requests("GET /loop/"));
    }

    @Test
    void redirectWithoutLocationFails() {
        web.route("GET", "/alice/", (request, form) -> Mono.just(HttpResponse.status(HttpStatus.FOUND)));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void redirectWithAnInvalidLocationFails() {
        web.route("GET", "/alice/", (request, form) -> Mono.just(HttpResponse.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "http://a b/")));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void oversizedProfileFails() {
        web.html("/alice/", head("<link rel=\"indieauth-metadata\" href=\"" + authServer.metadataUrl() + "\">") + "x".repeat(8192));
        assertNull(redirectsTo("/alice/"));
    }

    @Test
    void slowProfileFailsWithinTheReadTimeout() {
        web.route("GET", "/slow/", (request, form) -> Mono.<HttpResponse<?>>just(HttpResponse.ok("late")).delayElement(Duration.ofSeconds(5)));
        long start = System.nanoTime();
        assertNull(redirectsTo("/slow/"));
        assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofSeconds(4)) < 0);
    }
}
