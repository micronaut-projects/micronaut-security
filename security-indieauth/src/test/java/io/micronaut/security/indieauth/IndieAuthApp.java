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

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.uri.UriBuilder;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.event.LoginFailedEvent;
import io.micronaut.security.event.LoginSuccessfulEvent;
import jakarta.inject.Singleton;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The application under test, which signs users in with IndieAuth, and the browser that drives it.
 */
final class IndieAuthApp implements AutoCloseable {

    static final String SPEC_NAME = "IndieAuthApp";
    static final String CLIENT_ID = "https://app.example/";
    static final String LOGIN_FAILURE = "/login-failed";
    static final String LOGIN_SUCCESS = "/home";
    static final String JWT_COOKIE = "JWT";
    /** A property value that removes the default value of the property. */
    static final String REMOVE = "<remove>";

    final EmbeddedServer server;
    final BlockingHttpClient client;
    final Events events;

    IndieAuthApp(Map<String, Object> properties) {
        Map<String, Object> configuration = new HashMap<>();
        configuration.put("spec.name", SPEC_NAME);
        configuration.put("micronaut.security.authentication", "cookie");
        configuration.put("micronaut.security.token.jwt.signatures.secret.generator.secret", "test-fixture-not-a-secret-test-fixture-not-a-secret");
        configuration.put("micronaut.security.redirect.login-failure", LOGIN_FAILURE);
        configuration.put("micronaut.security.redirect.login-success", LOGIN_SUCCESS);
        configuration.put("micronaut.http.client.follow-redirects", false);
        configuration.put("micronaut.security.indieauth.client-id", CLIENT_ID);
        configuration.put("micronaut.security.indieauth.allow-http", true);
        configuration.put("micronaut.security.indieauth.allow-port", true);
        configuration.put("micronaut.security.indieauth.allow-private-addresses", true);
        configuration.putAll(properties);
        configuration.values().removeIf(REMOVE::equals);
        server = ApplicationContext.run(EmbeddedServer.class, configuration);
        client = server.getApplicationContext().createBean(HttpClient.class, server.getURL()).toBlocking();
        events = server.getApplicationContext().getBean(Events.class);
    }

    String callbackUrl() {
        return server.getURL() + "/oauth/callback/indieauth";
    }

    HttpResponse<?> login(String me) {
        UriBuilder uri = UriBuilder.of("/oauth/login/indieauth");
        if (me != null) {
            uri.queryParam("me", me);
        }
        return exchange(HttpRequest.GET(uri.build()));
    }

    HttpResponse<?> exchange(MutableHttpRequest<?> request) {
        try {
            return client.exchange(request);
        } catch (HttpClientResponseException e) {
            return e.getResponse();
        }
    }

    /**
     * Sends the callback the authorization server redirected to, with the cookies of the login response.
     */
    HttpResponse<?> callback(String location, List<Cookie> cookies) {
        URI uri = URI.create(location);
        MutableHttpRequest<?> request = HttpRequest.GET(uri.getRawPath() + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery()));
        cookies.forEach(request::cookie);
        return exchange(request);
    }

    static List<Cookie> cookies(HttpResponse<?> response) {
        return new ArrayList<>(response.getCookies().getAll());
    }

    static String location(HttpResponse<?> response) {
        return response.getHeaders().get(HttpHeaders.LOCATION);
    }

    static Map<String, String> query(String location) {
        Map<String, String> parameters = new HashMap<>();
        String query = URI.create(location).getRawQuery();
        if (query != null) {
            for (String pair : query.split("&")) {
                String[] parts = pair.split("=", 2);
                parameters.put(java.net.URLDecoder.decode(parts[0], java.nio.charset.StandardCharsets.UTF_8),
                    parts.length > 1 ? java.net.URLDecoder.decode(parts[1], java.nio.charset.StandardCharsets.UTF_8) : "");
            }
        }
        return parameters;
    }

    static boolean isLoggedIn(HttpResponse<?> response) {
        return response.getCookies().get(JWT_COOKIE) != null;
    }

    @Override
    public void close() {
        server.close();
    }

    /**
     * Captures the login events of the application.
     */
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class Events {
        final List<Authentication> successes = new CopyOnWriteArrayList<>();
        final List<LoginFailedEvent> failures = new CopyOnWriteArrayList<>();

        void reset() {
            successes.clear();
            failures.clear();
        }

        @Singleton
        @Requires(property = "spec.name", value = SPEC_NAME)
        static class SuccessListener implements ApplicationEventListener<LoginSuccessfulEvent> {
            private final Events events;

            SuccessListener(Events events) {
                this.events = events;
            }

            @Override
            public void onApplicationEvent(LoginSuccessfulEvent event) {
                events.successes.add((Authentication) event.getSource());
            }
        }

        @Singleton
        @Requires(property = "spec.name", value = SPEC_NAME)
        static class FailureListener implements ApplicationEventListener<LoginFailedEvent> {
            private final Events events;

            FailureListener(Events events) {
                this.events = events;
            }

            @Override
            public void onApplicationEvent(LoginFailedEvent event) {
                events.failures.add(event);
            }
        }
    }
}
