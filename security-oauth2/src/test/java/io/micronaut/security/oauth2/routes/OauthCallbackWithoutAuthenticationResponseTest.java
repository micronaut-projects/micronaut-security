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
package io.micronaut.security.oauth2.routes;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.authentication.AuthenticationFailed;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.event.LoginFailedEvent;
import io.micronaut.security.oauth2.endpoint.authorization.state.State;
import io.micronaut.security.oauth2.endpoint.token.response.OauthAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.TokenResponse;
import io.micronaut.security.rules.SecurityRule;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * A plain OAuth 2.0 callback which produces no authentication response, here because the
 * {@link OauthAuthenticationMapper} emits nothing, is answered with a bare {@code 401 Unauthorized} and publishes
 * exactly one {@link LoginFailedEvent}.
 */
class OauthCallbackWithoutAuthenticationResponseTest {
    private static final String AUTH_SERVER = "OauthCallbackWithoutAuthenticationResponseTestAuthServer";
    private static final String APP = "OauthCallbackWithoutAuthenticationResponseTestApp";
    private static final String CLIENT_NAME = "plain";

    @Test
    void callbackWithoutAuthenticationResponsePublishesOneLoginFailedEvent() {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", AUTH_SERVER));
             EmbeddedServer app = ApplicationContext.run(EmbeddedServer.class, CollectionUtils.mapOf(
                 "spec.name", APP,
                 "micronaut.security.authentication", "cookie",
                 "micronaut.http.client.follow-redirects", false,
                 "micronaut.security.token.jwt.signatures.secret.generator.secret", "test-fixture-not-a-secret-test-fixture-not-a-secret",
                 "micronaut.security.oauth2.clients." + CLIENT_NAME + ".client-id", "myclient",
                 "micronaut.security.oauth2.clients." + CLIENT_NAME + ".client-secret", "test-fixture-not-a-secret",
                 "micronaut.security.oauth2.clients." + CLIENT_NAME + ".authorization.url", "http://localhost:" + authServer.getPort() + "/authorize",
                 "micronaut.security.oauth2.clients." + CLIENT_NAME + ".token.url", "http://localhost:" + authServer.getPort() + "/token"));
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            HttpResponse<?> redirect = exchange(client, HttpRequest.GET("/oauth/login/" + CLIENT_NAME));
            assertEquals(HttpStatus.FOUND, redirect.status());
            String state = queryParameter(URI.create(redirect.getHeaders().get(HttpHeaders.LOCATION)), "state");
            assertNotNull(state, "the authorization request must carry a state");
            MutableHttpRequest<?> callback = HttpRequest.POST("/oauth/callback/" + CLIENT_NAME,
                    CollectionUtils.mapOf("code", "code-fixture", "state", state))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED);
            for (Cookie cookie : redirect.getCookies().getAll()) {
                callback.cookie(cookie);
            }

            HttpResponse<?> response = exchange(client, callback);

            assertEquals(HttpStatus.UNAUTHORIZED, response.status(), "the response must stay a bare 401");
            assertEquals(1, app.getApplicationContext().getBean(SilentMapper.class).calls.size(), "the mapper must have been reached");
            List<LoginFailedEvent> events = app.getApplicationContext().getBean(LoginFailedEventRecorder.class).events;
            assertEquals(1, events.size(), "exactly one LoginFailedEvent must be published");
            AuthenticationFailed failure = assertInstanceOf(AuthenticationFailed.class, events.getFirst().getSource());
            assertEquals("Login did not produce an authentication response", failure.getMessage().orElseThrow());
            assertNull(events.getFirst().getAuthenticationRequest());
        }
    }

    private static HttpResponse<?> exchange(BlockingHttpClient client, HttpRequest<?> request) {
        try {
            return client.exchange(request);
        } catch (HttpClientResponseException e) {
            return e.getResponse();
        }
    }

    private static @Nullable String queryParameter(URI uri, String name) {
        for (String pair : uri.getRawQuery().split("&")) {
            int i = pair.indexOf('=');
            if (i > 0 && name.equals(URLDecoder.decode(pair.substring(0, i), StandardCharsets.UTF_8))) {
                return URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    /**
     * The mapper of the plain OAuth 2.0 client: it emits no authentication response.
     */
    @Requires(property = "spec.name", value = APP)
    @Named(CLIENT_NAME)
    @Singleton
    static class SilentMapper implements OauthAuthenticationMapper {
        final List<TokenResponse> calls = new CopyOnWriteArrayList<>();

        @Override
        public Publisher<AuthenticationResponse> createAuthenticationResponse(TokenResponse tokenResponse, @Nullable State state) {
            calls.add(tokenResponse);
            return Mono.empty();
        }
    }

    @Requires(property = "spec.name", value = APP)
    @Singleton
    static class LoginFailedEventRecorder implements ApplicationEventListener<LoginFailedEvent> {
        final List<LoginFailedEvent> events = new CopyOnWriteArrayList<>();

        @Override
        public void onApplicationEvent(LoginFailedEvent event) {
            events.add(event);
        }
    }

    @Requires(property = "spec.name", value = AUTH_SERVER)
    @Controller
    static class TokenEndpoint {
        @Secured(SecurityRule.IS_ANONYMOUS)
        @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
        @Post("/token")
        HttpResponse<String> token(@Body("grant_type") String grantType) {
            return HttpResponse.ok("""
                {"access_token": "opaque-access-token-fixture", "token_type": "Bearer", "expires_in": 3600}
                """).contentType(MediaType.APPLICATION_JSON_TYPE);
        }
    }
}
