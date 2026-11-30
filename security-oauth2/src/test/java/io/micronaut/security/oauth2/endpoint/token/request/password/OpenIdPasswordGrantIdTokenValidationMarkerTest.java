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
package io.micronaut.security.oauth2.endpoint.token.request.password;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.core.annotation.Order;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.Produces;
import io.micronaut.http.annotation.ResponseFilter;
import io.micronaut.http.annotation.ServerFilter;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.authentication.UsernamePasswordCredentials;
import io.micronaut.security.event.LoginFailedEvent;
import io.micronaut.security.oauth2.endpoint.token.response.validation.ReactiveOpenIdTokenResponseValidator;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.security.token.Claims;
import io.micronaut.security.token.jwt.validator.GenericJwtClaimsValidator;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * In the password grant flow, the {@link GenericJwtClaimsValidator} beans validate the ID token returned by the token
 * endpoint with the login request, marked with {@link ReactiveOpenIdTokenResponseValidator#ID_TOKEN_VALIDATION_ATTRIBUTE}.
 * A login whose ID token is refused is answered with {@code 401 Unauthorized} and publishes exactly one
 * {@link LoginFailedEvent}, whatever the authentication provider strategy.
 */
class OpenIdPasswordGrantIdTokenValidationMarkerTest {
    private static final String AUTH_SERVER = "OpenIdPasswordGrantIdTokenValidationMarkerTestAuthServer";
    private static final String APP = "OpenIdPasswordGrantIdTokenValidationMarkerTestApp";
    private static final String CLIENT_ID = "myclient";
    private static final String CLIENT_NAME = "authserver";
    private static final String PASSWORD = "test-fixture-not-a-secret";
    private static final String ADMITTED_USER = "alice";
    private static final String REFUSED_USER = "mallory";
    private static final String MARKER = ReactiveOpenIdTokenResponseValidator.ID_TOKEN_VALIDATION_ATTRIBUTE;

    @ParameterizedTest
    @ValueSource(strings = {"ANY", "ALL"})
    void loginRequestIsMarkedWhileTheIdTokenIsValidated(String strategy) {
        try (EmbeddedServer authServer = startAuthServer();
             EmbeddedServer app = startApp(authServer, strategy);
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            Map<String, Object> body = client.retrieve(loginRequest(ADMITTED_USER), Argument.mapOf(String.class, Object.class));
            assertNotNull(body.get("access_token"), "the login must succeed");

            MarkerRecorder recorder = app.getApplicationContext().getBean(MarkerRecorder.class);
            assertEquals(List.of(new Call("/login", true)), recorder.calls,
                "the ID token must be validated exactly once, with the login request marked");
            assertEquals(List.of(false), recorder.markerAfterLogin,
                "the marker must be removed from the login request once the ID token is validated");
            assertTrue(app.getApplicationContext().getBean(LoginFailedEventRecorder.class).events.isEmpty());
        }
    }

    /**
     * The password grant provider also authenticates requests carrying HTTP Basic credentials: the ID token is then
     * validated with that request, marked.
     */
    @Test
    void basicAuthRequestIsMarkedWhileTheIdTokenIsValidated() {
        try (EmbeddedServer authServer = startAuthServer();
             EmbeddedServer app = startApp(authServer, "ANY");
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            assertEquals(ADMITTED_USER, client.retrieve(HttpRequest.GET("/secured").basicAuth(ADMITTED_USER, PASSWORD)));
            assertEquals(List.of(new Call("/secured", true)), app.getApplicationContext().getBean(MarkerRecorder.class).calls);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"ANY", "ALL"})
    void idTokenRefusedByAGenericClaimsValidatorPublishesOneLoginFailedEvent(String strategy) {
        try (EmbeddedServer authServer = startAuthServer();
             EmbeddedServer app = startApp(authServer, strategy);
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
                () -> client.exchange(loginRequest(REFUSED_USER)));
            assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());

            List<LoginFailedEvent> events = app.getApplicationContext().getBean(LoginFailedEventRecorder.class).events;
            assertEquals(1, events.size(), "exactly one LoginFailedEvent must be published");
            assertEquals(REFUSED_USER, events.getFirst().getAuthenticationRequest().getIdentity());
        }
    }

    private static EmbeddedServer startAuthServer() {
        return ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", AUTH_SERVER));
    }

    private static EmbeddedServer startApp(EmbeddedServer authServer, String strategy) {
        return ApplicationContext.run(EmbeddedServer.class, Map.of(
            "spec.name", APP,
            "micronaut.security.authentication", "bearer",
            "micronaut.security.authentication-provider-strategy", strategy,
            "micronaut.security.token.jwt.signatures.secret.generator.secret", "test-fixture-not-a-secret-test-fixture-not-a-secret",
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".grant-type", "password",
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".client-id", CLIENT_ID,
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".client-secret", PASSWORD,
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".openid.issuer", issuer(authServer)));
    }

    private static String issuer(EmbeddedServer authServer) {
        return "http://localhost:" + authServer.getPort() + "/oauth2/default";
    }

    private static HttpRequest<?> loginRequest(String username) {
        return HttpRequest.POST("/login", new UsernamePasswordCredentials(username, PASSWORD));
    }

    /**
     * Refuses the ID token of {@value #REFUSED_USER} during the login.
     */
    @Requires(property = "spec.name", value = APP)
    @Singleton
    static class RefusedUserValidator implements GenericJwtClaimsValidator<HttpRequest<?>> {
        @Override
        public boolean validate(@NonNull Claims claims, @Nullable HttpRequest<?> request) {
            return !(request != null
                && request.getAttribute(MARKER, Boolean.class).orElse(false)
                && REFUSED_USER.equals(claims.get(Claims.SUBJECT)));
        }
    }

    /**
     * @param path The path of the request the validator received, or {@code null} without a request
     * @param marked Whether the request carried the ID token validation attribute
     */
    record Call(@Nullable String path, boolean marked) {
    }

    /**
     * Records every validation, running before the other validators so that a refusal does not hide a call.
     */
    @Requires(property = "spec.name", value = APP)
    @Order(Integer.MIN_VALUE)
    @Singleton
    static class MarkerRecorder implements GenericJwtClaimsValidator<HttpRequest<?>> {
        final List<Call> calls = new CopyOnWriteArrayList<>();
        final List<Boolean> markerAfterLogin = new CopyOnWriteArrayList<>();

        @Override
        public boolean validate(@NonNull Claims claims, @Nullable HttpRequest<?> request) {
            calls.add(request == null ? new Call(null, false) : new Call(request.getPath(), request.getAttribute(MARKER, Boolean.class).orElse(false)));
            return true;
        }
    }

    @Requires(property = "spec.name", value = APP)
    @ServerFilter("/login")
    static class LoginMarkerFilter {
        private final MarkerRecorder recorder;

        LoginMarkerFilter(MarkerRecorder recorder) {
            this.recorder = recorder;
        }

        @ResponseFilter
        void afterLogin(HttpRequest<?> request) {
            recorder.markerAfterLogin.add(request.getAttribute(MARKER).isPresent());
        }
    }

    @Requires(property = "spec.name", value = APP)
    @Controller("/secured")
    static class SecuredController {
        @Secured(SecurityRule.IS_AUTHENTICATED)
        @Produces(MediaType.TEXT_PLAIN)
        @Get
        String index(Authentication authentication) {
            return authentication.getName();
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
    @Singleton
    static class ProviderKey {
        final RSAKey key;

        ProviderKey() throws JOSEException {
            this.key = new RSAKeyGenerator(2048).keyID("test-key").generate();
        }
    }

    @Requires(property = "spec.name", value = AUTH_SERVER)
    @Controller("/oauth2/default")
    static class MockOpenIdProviderController {
        private final ProviderKey providerKey;
        private final EmbeddedServer embeddedServer;

        MockOpenIdProviderController(ProviderKey providerKey, EmbeddedServer embeddedServer) {
            this.providerKey = providerKey;
            this.embeddedServer = embeddedServer;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get("/.well-known/openid-configuration")
        HttpResponse<String> configuration() {
            String issuer = issuer(embeddedServer);
            return HttpResponse.ok("""
                {
                  "issuer": "%s",
                  "authorization_endpoint": "%s/authorize",
                  "token_endpoint": "%s/token",
                  "jwks_uri": "%s/keys",
                  "response_types_supported": ["code"],
                  "subject_types_supported": ["public"],
                  "id_token_signing_alg_values_supported": ["RS256"],
                  "token_endpoint_auth_methods_supported": ["client_secret_basic"]
                }
                """.formatted(issuer, issuer, issuer, issuer)).contentType(MediaType.APPLICATION_JSON_TYPE);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get("/keys")
        HttpResponse<String> keys() {
            return HttpResponse.ok(new JWKSet(providerKey.key.toPublicJWK()).toString()).contentType(MediaType.APPLICATION_JSON_TYPE);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
        @Post("/token")
        HttpResponse<String> token(@Body("grant_type") String grantType,
                                   @Body("username") String username,
                                   @Body("password") String password) throws JOSEException {
            if (!"password".equals(grantType) || !PASSWORD.equals(password)) {
                return HttpResponse.badRequest("{\"error\":\"invalid_grant\"}").contentType(MediaType.APPLICATION_JSON_TYPE);
            }
            Instant now = Instant.now();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer(embeddedServer))
                .subject(username)
                .audience(CLIENT_ID)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(Duration.ofHours(1))))
                .build();
            SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(providerKey.key.getKeyID()).build(), claims);
            idToken.sign(new RSASSASigner(providerKey.key));
            return HttpResponse.ok("""
                {
                  "access_token": "opaque-access-token-fixture",
                  "id_token": "%s",
                  "token_type": "Bearer",
                  "expires_in": 3600
                }
                """.formatted(idToken.serialize())).contentType(MediaType.APPLICATION_JSON_TYPE);
        }
    }
}
