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

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.endpoint.authorization.state.State;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An application replaces the mapper to grant roles or refuse users.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IndieAuthAuthenticationMapperTest {

    private static final String MAPPER = "indieauth-test.mapper";

    private IndieWeb web;
    private IndieAuthApp app;
    private IndieWeb.AuthServer authServer;

    @BeforeAll
    void start() {
        web = new IndieWeb();
        app = new IndieAuthApp(Map.of(MAPPER, "allow-list", "app.admins", web.url("/alice/")));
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
        web.profileWithMetadata("/mallory/", authServer);
    }

    private HttpResponse<?> signIn(String me) {
        HttpResponse<?> login = app.login(web.url(me));
        String callback = IndieAuthApp.location(authServer.authorizeResponse(HttpRequest.GET(IndieAuthApp.location(login))));
        return app.callback(callback, IndieAuthApp.cookies(login));
    }

    @Test
    void customMapperGrantsRoles() {
        assertTrue(IndieAuthApp.isLoggedIn(signIn("/alice/")));
        assertEquals(List.of("ADMIN"), List.copyOf(app.events.successes.getFirst().getRoles()));
        assertEquals(web.url("/alice/"), app.events.successes.getFirst().getAttributes().get("me"));
    }

    @Test
    void lookalikeProfileUrlIsRefused() {
        web.profileWithMetadata("/evil/alice/", authServer);
        assertFalse(IndieAuthApp.isLoggedIn(signIn("/evil/alice/")));
    }

    @Test
    void customMapperRefusesUsers() {
        HttpResponse<?> response = signIn("/mallory/");
        assertEquals(HttpStatus.SEE_OTHER, response.status());
        assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
        assertFalse(IndieAuthApp.isLoggedIn(response));
        assertEquals("unknown user", app.events.failures.getFirst().getSource() instanceof AuthenticationResponse r ? r.getMessage().orElse(null) : null);
    }

    @Test
    void defaultMapperWithoutIssuerOrProfile() {
        AuthenticationResponse response = Mono.from(new DefaultIndieAuthAuthenticationMapper()
            .createAuthenticationResponse(new IndieAuthProfile("https://alice.example/", null, null), null)).block();
        assertNotNull(response);
        var attributes = response.getAuthentication().orElseThrow().getAttributes();
        assertEquals("https://alice.example/", attributes.get("me"));
        assertEquals("indieauth", attributes.get("oauth2Provider"));
        assertNull(attributes.get("issuer"));
        assertNull(attributes.get("profile"));
    }

    @Requires(property = MAPPER, value = "allow-list")
    //tag::clazz[]
    @Replaces(IndieAuthAuthenticationMapper.class) // <1>
    @Singleton
    static class AllowListMapper implements IndieAuthAuthenticationMapper {

        private final Set<String> admins;

        AllowListMapper(@Property(name = "app.admins") Set<String> admins) { // <2>
            this.admins = admins;
        }

        @Override
        public Publisher<AuthenticationResponse> createAuthenticationResponse(IndieAuthProfile profile, @Nullable State state) {
            if (admins.contains(profile.me())) { // <3>
                return Mono.just(AuthenticationResponse.success(profile.me(), List.of("ADMIN"),
                    Map.of("oauth2Provider", "indieauth", "me", profile.me()))); // <4>
            }
            return Mono.just(AuthenticationResponse.failure("unknown user")); // <5>
        }
    }
    //end::clazz[]
}
