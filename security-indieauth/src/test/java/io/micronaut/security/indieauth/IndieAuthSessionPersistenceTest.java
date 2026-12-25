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

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The request is kept in the HTTP session with {@code persistence=session}.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IndieAuthSessionPersistenceTest {

    private IndieWeb web;
    private IndieAuthApp app;

    @BeforeAll
    void start() {
        web = new IndieWeb();
        app = new IndieAuthApp(Map.of("micronaut.security.indieauth.persistence", "session"));
    }

    @AfterAll
    void stop() {
        app.close();
        web.close();
    }

    @Test
    void signInWithTheRequestInTheSession() {
        IndieWeb.AuthServer authServer = web.authServer("/as/");
        web.profileWithMetadata("/alice/", authServer);
        HttpResponse<?> login = app.login(web.url("/alice/"));
        assertEquals(HttpStatus.FOUND, login.status());
        assertNull(login.getCookies().get("INDIEAUTH_REQUEST"));
        List<Cookie> cookies = IndieAuthApp.cookies(login);
        String callback = IndieAuthApp.location(authServer.authorizeResponse(HttpRequest.GET(IndieAuthApp.location(login))));

        assertTrue(IndieAuthApp.isLoggedIn(app.callback(callback, cookies)));
        // the request is removed from the session once read: even a server that redeems the code again,
        // with the state and PKCE cookies still present, does not sign the user in a second time
        authServer.me = web.url("/alice/");
        authServer.acceptAnyCode = true;
        assertFalse(IndieAuthApp.isLoggedIn(app.callback(callback, cookies)));
        assertEquals(1, web.requests("POST /as/auth"), "the replayed code was not redeemed");
        // without the session cookie there is no request
        assertFalse(IndieAuthApp.isLoggedIn(app.callback(callback, cookies.stream().filter(c -> !c.getName().equals("SESSION")).toList())));
    }
}
