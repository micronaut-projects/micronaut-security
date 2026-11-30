/*
 * Copyright 2026 original authors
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
package io.micronaut.security.endpoints;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.authentication.AuthenticationFailed;
import io.micronaut.security.authentication.AuthenticationRequest;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.authentication.UsernamePasswordCredentials;
import io.micronaut.security.authentication.provider.ReactiveAuthenticationProvider;
import io.micronaut.security.event.LoginFailedEvent;
import io.micronaut.security.handlers.LoginHandler;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A login for which no authentication provider responds is answered with {@code 401 Unauthorized} and publishes
 * exactly one {@link LoginFailedEvent}, whatever the authentication provider strategy.
 */
class LoginControllerNoAuthenticationResponseTest {
    private static final String SPEC_NAME = "LoginControllerNoAuthenticationResponseTest";
    private static final String USERNAME = "sherlock";

    /**
     * With the default strategy, the authenticator emits nothing, so the controller answers with a bare
     * {@code 401 Unauthorized} without calling the {@link LoginHandler}, and publishes the event itself.
     */
    @Test
    void loginWithoutAuthenticationResponsePublishesOneLoginFailedEvent() {
        try (EmbeddedServer server = startServer("ANY");
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            assertLoginUnauthorized(httpClient.toBlocking());

            LoginFailedEvent event = singleLoginFailedEvent(server);
            AuthenticationFailed failure = assertInstanceOf(AuthenticationFailed.class, event.getSource());
            assertEquals("Login did not produce an authentication response", failure.getMessage().orElseThrow());
            assertTrue(server.getApplicationContext().getBean(LoginHandlerStub.class).failures.isEmpty(),
                "the response must not change: no login failure handling");
        }
    }

    /**
     * With the {@code ALL} strategy, a provider which does not respond already makes the authentication fail, and the
     * controller publishes the event for that failure: the event must not be published twice.
     */
    @Test
    void loginWithoutAuthenticationResponseWithAllStrategyPublishesOneLoginFailedEvent() {
        try (EmbeddedServer server = startServer("ALL");
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            assertLoginUnauthorized(httpClient.toBlocking());

            LoginFailedEvent event = singleLoginFailedEvent(server);
            assertSame(server.getApplicationContext().getBean(LoginHandlerStub.class).failures.getFirst(), event.getSource());
        }
    }

    private static EmbeddedServer startServer(String strategy) {
        return ApplicationContext.run(EmbeddedServer.class, Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.security.authentication-provider-strategy", strategy));
    }

    private static void assertLoginUnauthorized(BlockingHttpClient client) {
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(HttpRequest.POST("/login", new UsernamePasswordCredentials(USERNAME, "not-a-secret-fixture"))));
        assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
    }

    private static LoginFailedEvent singleLoginFailedEvent(EmbeddedServer server) {
        List<LoginFailedEvent> events = server.getApplicationContext().getBean(LoginFailedEventRecorder.class).events;
        assertEquals(1, events.size(), "exactly one LoginFailedEvent must be published");
        LoginFailedEvent event = events.getFirst();
        assertEquals(USERNAME, event.getAuthenticationRequest().getIdentity());
        return event;
    }

    /**
     * A provider which never responds, such as an OpenID password grant whose ID token fails validation.
     */
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class SilentAuthenticationProvider<B> implements ReactiveAuthenticationProvider<HttpRequest<B>, String, String> {
        @Override
        public Publisher<AuthenticationResponse> authenticate(HttpRequest<B> requestContext,
                                                              AuthenticationRequest<String, String> authenticationRequest) {
            return Mono.empty();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class LoginFailedEventRecorder implements ApplicationEventListener<LoginFailedEvent> {
        final List<LoginFailedEvent> events = new CopyOnWriteArrayList<>();

        @Override
        public void onApplicationEvent(LoginFailedEvent event) {
            events.add(event);
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class LoginHandlerStub implements LoginHandler<HttpRequest<?>, MutableHttpResponse<?>> {
        final List<AuthenticationResponse> failures = new CopyOnWriteArrayList<>();

        @Override
        public MutableHttpResponse<?> loginSuccess(Authentication authentication, HttpRequest<?> request) {
            return HttpResponse.ok();
        }

        @Override
        public MutableHttpResponse<?> loginRefresh(Authentication authentication, String refreshToken, HttpRequest<?> request) {
            return HttpResponse.ok();
        }

        @Override
        public MutableHttpResponse<?> loginFailed(AuthenticationResponse authenticationResponse, HttpRequest<?> request) {
            failures.add(authenticationResponse);
            return HttpResponse.unauthorized();
        }
    }
}
