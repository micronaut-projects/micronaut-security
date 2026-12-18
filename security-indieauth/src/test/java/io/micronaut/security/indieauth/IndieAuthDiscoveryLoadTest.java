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
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.endpoint.authorization.state.State;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.Semaphore;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Discovery under load: Link headers spare the parse, parsing is bounded, and the deadline covers only the requests.
 */
class IndieAuthDiscoveryLoadTest {

    private static final String MAPPER = "indieauth-test.slow-mapper";

    @Test
    void linkHeaderNeedsNoParseAndParsingIsBounded() {
        try (IndieWeb web = new IndieWeb(); IndieAuthApp app = new IndieAuthApp(Map.of())) {
            IndieWeb.AuthServer authServer = web.authServer("/as/");
            web.route("GET", "/header/", (request, form) -> Mono.just(HttpResponse.ok("<html><head></head></html>")
                .contentType(MediaType.TEXT_HTML_TYPE)
                .header(HttpHeaders.LINK, "<" + authServer.metadataUrl() + ">; rel=\"indieauth-metadata\"")));
            web.profileWithMetadata("/html/", authServer);
            Semaphore permits = app.server.getApplicationContext().getBean(IndieAuthDiscovery.class).parsePermits;
            int available = permits.drainPermits();
            try {
                // no parse is needed when the Link header declares the metadata
                assertEquals(HttpStatus.FOUND, app.login(web.url("/header/")).status());
                // a page that needs parsing fails at once while every parse permit is taken
                HttpResponse<?> refused = app.login(web.url("/html/"));
                assertEquals(HttpStatus.SEE_OTHER, refused.status());
                assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(refused));
            } finally {
                permits.release(available);
            }
            assertEquals(HttpStatus.FOUND, app.login(web.url("/html/")).status());
        }
    }

    @Test
    void deadlineDoesNotCoverTheMapper() {
        try (IndieWeb web = new IndieWeb(); IndieAuthApp app = new IndieAuthApp(Map.of(
            MAPPER, true,
            "micronaut.security.indieauth.connect-timeout", "500ms",
            "micronaut.security.indieauth.read-timeout", "500ms"))) {
            IndieWeb.AuthServer authServer = web.authServer("/as/");
            web.profileWithMetadata("/alice/", authServer);
            HttpResponse<?> login = app.login(web.url("/alice/"));
            String callback = IndieAuthApp.location(authServer.authorizeResponse(HttpRequest.GET(IndieAuthApp.location(login))));
            // the mapper takes longer than the 2 s deadline of the requests
            assertTrue(IndieAuthApp.isLoggedIn(app.callback(callback, IndieAuthApp.cookies(login))));
        }
    }

    @Requires(property = MAPPER, value = "true")
    @Replaces(IndieAuthAuthenticationMapper.class)
    @Singleton
    static class SlowMapper implements IndieAuthAuthenticationMapper {
        @Override
        public Publisher<AuthenticationResponse> createAuthenticationResponse(IndieAuthProfile profile, @Nullable State state) {
            return Mono.just(AuthenticationResponse.success(profile.me())).delayElement(Duration.ofSeconds(3));
        }
    }
}
