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
package io.micronaut.security.oauth2.endpoint.authorization.response;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.annotation.Value;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.core.annotation.Order;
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
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.Produces;
import io.micronaut.http.annotation.ResponseFilter;
import io.micronaut.http.annotation.ServerFilter;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.authentication.AuthenticationFailed;
import io.micronaut.security.event.LoginFailedEvent;
import io.micronaut.security.oauth2.endpoint.token.response.validation.ReactiveOpenIdTokenResponseValidator;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.security.token.Claims;
import io.micronaut.security.token.jwt.validator.GenericJwtClaimsValidator;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A {@link GenericJwtClaimsValidator} written for the bearer tokens of incoming requests also validates the ID token
 * returned by the OpenID provider during the authorization code flow. The request it receives then carries
 * {@link ReactiveOpenIdTokenResponseValidator#ID_TOKEN_VALIDATION_ATTRIBUTE}, so that it can step aside.
 */
class OpenIdIdTokenValidationMarkerTest {
    private static final String AUTH_SERVER = "OpenIdIdTokenValidationMarkerTestAuthServer";
    private static final String APP = "OpenIdIdTokenValidationMarkerTestApp";
    private static final String MODE_PROPERTY = "marker-test-mode";
    private static final String ALLOWED_ISSUERS_PROPERTY = "marker-test-allowed-issuers";
    private static final String APP_ISSUER = "my-app";
    private static final String TRUSTED_ISSUER = "https://trusted.example.com";
    private static final String FOREIGN_ISSUER = "https://foreign.example.com";
    private static final String CLIENT_ID = "myclient";
    private static final String CLIENT_NAME = "authserver";
    private static final String CALLBACK_PATH = "/oauth/callback/" + CLIENT_NAME;
    private static final String SECRET = "test-fixture-not-a-secret-test-fixture-not-a-secret";
    private static final String ADMITTED_USER = "alice";
    private static final String REFUSED_USER = "mallory";
    private static final String JWT_COOKIE = "JWT";
    private static final String MARKER = ReactiveOpenIdTokenResponseValidator.ID_TOKEN_VALIDATION_ATTRIBUTE;

    @Test
    void authorizationCodeLoginSucceedsWithAnIssuerAllowlistValidator() {
        try (EmbeddedServer authServer = startAuthServer();
             EmbeddedServer app = startCookieApp(authServer);
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            String jwt = authenticate(client, ADMITTED_USER).orElseThrow(() -> new AssertionError("the user was not logged in"));
            assertEquals(ADMITTED_USER, client.retrieve(HttpRequest.GET("/").cookie(Cookie.of(JWT_COOKIE, jwt))));
            assertTrue(app.getApplicationContext().getBean(LoginFailedEventRecorder.class).events.isEmpty(),
                "a successful login must not publish a LoginFailedEvent");
        }
    }

    @Test
    void bearerTokensAreStillValidatedAgainstTheAllowlist() throws JOSEException {
        try (EmbeddedServer authServer = startAuthServer();
             EmbeddedServer app = startCookieApp(authServer);
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            assertEquals(HttpStatus.UNAUTHORIZED, exchange(client, HttpRequest.GET("/").bearerAuth(bearerToken(FOREIGN_ISSUER))).status());
            assertEquals(HttpStatus.OK, exchange(client, HttpRequest.GET("/").bearerAuth(bearerToken(TRUSTED_ISSUER))).status());
            MarkerRecorder recorder = app.getApplicationContext().getBean(MarkerRecorder.class);
            assertEquals(2, recorder.calls.size());
            assertTrue(recorder.calls.stream().noneMatch(Call::marked), "a bearer token must be validated without the marker");
        }
    }

    @Test
    void markerIsSetOnlyWhileTheIdTokenIsValidatedDuringTheCallback() {
        try (EmbeddedServer authServer = startAuthServer();
             EmbeddedServer app = startCookieApp(authServer);
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            String jwt = authenticate(client, ADMITTED_USER).orElseThrow(() -> new AssertionError("the user was not logged in"));
            client.retrieve(HttpRequest.GET("/").cookie(Cookie.of(JWT_COOKIE, jwt)));

            MarkerRecorder recorder = app.getApplicationContext().getBean(MarkerRecorder.class);
            List<Call> marked = recorder.calls.stream().filter(Call::marked).toList();
            assertEquals(List.of(new Call(CALLBACK_PATH, issuer(authServer), true)), marked,
                "the provider's ID token must be validated exactly once, with the callback request marked");
            assertTrue(recorder.calls.contains(new Call("/", APP_ISSUER, false)),
                "the application's own token must be validated without the marker");
            assertEquals(List.of(false), recorder.markerAfterCallback,
                "the marker must be removed from the callback request once the ID token is validated");
        }
    }

    @Test
    void idTokenRefusedByAGenericClaimsValidatorPublishesOneLoginFailedEvent() {
        try (EmbeddedServer authServer = startAuthServer();
             EmbeddedServer app = startCookieApp(authServer);
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            HttpResponse<?> response = callback(client, REFUSED_USER);
            assertEquals(HttpStatus.UNAUTHORIZED, response.status(), "the response must stay a bare 401");
            assertTrue(response.getCookies().get(JWT_COOKIE) == null, "the refused user must not receive a JWT cookie");
            List<LoginFailedEvent> events = app.getApplicationContext().getBean(LoginFailedEventRecorder.class).events;
            assertEquals(1, events.size());
            AuthenticationFailed failure = assertInstanceOf(AuthenticationFailed.class, events.getFirst().getSource());
            assertEquals("Login did not produce an authentication response", failure.getMessage().orElseThrow());
        }
    }

    /**
     * With {@code micronaut.security.authentication=idtoken} the ID token is the request credential: it is validated
     * with the request and without the marker, so an issuer allowlist must contain the provider's issuer.
     */
    @Test
    void idTokenModeValidatesTheIdTokenCredentialWithoutTheMarker() {
        try (EmbeddedServer authServer = startAuthServer();
             EmbeddedServer app = startIdTokenApp(authServer, List.of(TRUSTED_ISSUER));
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            String idToken = authenticate(client, ADMITTED_USER).orElseThrow(() -> new AssertionError("the user was not logged in"));
            assertEquals(HttpStatus.UNAUTHORIZED, exchange(client, HttpRequest.GET("/").cookie(Cookie.of(JWT_COOKIE, idToken))).status());

            MarkerRecorder recorder = app.getApplicationContext().getBean(MarkerRecorder.class);
            assertEquals(List.of(new Call(CALLBACK_PATH, issuer(authServer), true), new Call("/", issuer(authServer), false)),
                recorder.calls);
        }
    }

    @Test
    void idTokenModeAcceptsTheIdTokenCredentialWhenTheProviderIssuerIsAllowed() {
        try (EmbeddedServer authServer = startAuthServer();
             EmbeddedServer app = startIdTokenApp(authServer, List.of(TRUSTED_ISSUER, issuer(authServer)));
             HttpClient httpClient = app.getApplicationContext().createBean(HttpClient.class, app.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            String idToken = authenticate(client, ADMITTED_USER).orElseThrow(() -> new AssertionError("the user was not logged in"));
            assertEquals(ADMITTED_USER, client.retrieve(HttpRequest.GET("/").cookie(Cookie.of(JWT_COOKIE, idToken))));
        }
    }

    private static EmbeddedServer startAuthServer() {
        return ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", AUTH_SERVER));
    }

    private static EmbeddedServer startCookieApp(EmbeddedServer authServer) {
        return startApp(authServer, "cookie", List.of());
    }

    private static EmbeddedServer startIdTokenApp(EmbeddedServer authServer, List<String> allowedIssuers) {
        return startApp(authServer, "idtoken", allowedIssuers);
    }

    private static EmbeddedServer startApp(EmbeddedServer authServer, String authentication, List<String> allowedIssuers) {
        return ApplicationContext.run(EmbeddedServer.class, CollectionUtils.mapOf(
            "spec.name", APP,
            MODE_PROPERTY, authentication,
            ALLOWED_ISSUERS_PROPERTY, allowedIssuers,
            "micronaut.application.name", APP_ISSUER,
            "micronaut.security.authentication", authentication,
            "micronaut.security.redirect.unauthorized.enabled", false,
            "micronaut.http.client.follow-redirects", false,
            "micronaut.security.token.jwt.signatures.secret.generator.secret", SECRET,
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".client-id", CLIENT_ID,
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".client-secret", "test-fixture-not-a-secret",
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".openid.issuer", issuer(authServer)));
    }

    private static String issuer(EmbeddedServer authServer) {
        return "http://localhost:" + authServer.getPort() + "/oauth2/default";
    }

    private static String bearerToken(String issuer) throws JOSEException {
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .issuer(issuer)
            .subject("api-client")
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plus(Duration.ofHours(1))))
            .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        jwt.sign(new MACSigner(SECRET.getBytes(StandardCharsets.UTF_8)));
        return jwt.serialize();
    }

    /**
     * Runs the authorization code flow for the given user.
     *
     * @return The JWT cookie issued by the application, or empty when the user was not logged in
     */
    private static Optional<String> authenticate(BlockingHttpClient client, String username) {
        return Optional.ofNullable(callback(client, username).getCookies().get(JWT_COOKIE)).map(Cookie::getValue);
    }

    /**
     * Starts the login to obtain the state and nonce, then delivers the authorization response to the callback. The
     * mock provider issues an ID token for the user named in the code, carrying the nonce the application sent.
     */
    private static HttpResponse<?> callback(BlockingHttpClient client, String username) {
        HttpResponse<?> redirect = exchange(client, HttpRequest.GET("/oauth/login/" + CLIENT_NAME));
        assertEquals(HttpStatus.FOUND, redirect.status());
        String location = redirect.getHeaders().get(HttpHeaders.LOCATION);
        assertNotNull(location);
        Map<String, String> parameters = queryParameters(URI.create(location));
        String state = parameters.get("state");
        String nonce = parameters.get("nonce");
        assertNotNull(state, "the authorization request must carry a state");
        assertNotNull(nonce, "the authorization request must carry a nonce");
        MutableHttpRequest<?> callback = HttpRequest.POST(CALLBACK_PATH,
                CollectionUtils.mapOf("code", username + ":" + nonce, "state", state))
            .contentType(MediaType.APPLICATION_FORM_URLENCODED);
        for (Cookie cookie : redirect.getCookies().getAll()) {
            callback.cookie(cookie);
        }
        return exchange(client, callback);
    }

    private static HttpResponse<?> exchange(BlockingHttpClient client, HttpRequest<?> request) {
        try {
            return client.exchange(request);
        } catch (HttpClientResponseException e) {
            return e.getResponse();
        }
    }

    private static Map<String, String> queryParameters(URI uri) {
        Map<String, String> parameters = new HashMap<>();
        String query = uri.getRawQuery();
        if (query != null) {
            for (String pair : query.split("&")) {
                int i = pair.indexOf('=');
                String name = URLDecoder.decode(i < 0 ? pair : pair.substring(0, i), StandardCharsets.UTF_8);
                String value = i < 0 ? "" : URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8);
                parameters.put(name, value);
            }
        }
        return parameters;
    }

    /**
     * The kind of validator reported in issue #2362, aware of the marker. The token-validation page of the user guide
     * includes it.
     */
    @Requires(property = "spec.name", value = APP)
    @Requires(property = MODE_PROPERTY, value = "cookie")
    //tag::issuerAllowlistValidator[]
    @Singleton
    static class IssuerAllowlistValidator implements GenericJwtClaimsValidator<HttpRequest<?>> {
        private static final Set<String> ALLOWED_ISSUERS = Set.of("my-app", "https://trusted.example.com");

        @Override
        public boolean validate(@NonNull Claims claims, @Nullable HttpRequest<?> request) {
            if (request != null && request.getAttribute(ReactiveOpenIdTokenResponseValidator.ID_TOKEN_VALIDATION_ATTRIBUTE, Boolean.class).orElse(false)) {
                return true; // the OpenID provider's ID token; OpenIdClaimsValidator beans validate its issuer
            }
            return ALLOWED_ISSUERS.contains(claims.get(Claims.ISSUER));
        }
    }
    //end::issuerAllowlistValidator[]

    /**
     * The same validator, with the allowed issuers taken from the configuration.
     */
    @Requires(property = "spec.name", value = APP)
    @Requires(property = MODE_PROPERTY, value = "idtoken")
    @Singleton
    static class ConfiguredIssuerAllowlistValidator implements GenericJwtClaimsValidator<HttpRequest<?>> {
        private final List<String> allowedIssuers;

        ConfiguredIssuerAllowlistValidator(@Value("${" + ALLOWED_ISSUERS_PROPERTY + "}") List<String> allowedIssuers) {
            this.allowedIssuers = allowedIssuers;
        }

        @Override
        public boolean validate(@NonNull Claims claims, @Nullable HttpRequest<?> request) {
            if (request != null && request.getAttribute(MARKER, Boolean.class).orElse(false)) {
                return true;
            }
            return allowedIssuers.contains(claims.get(Claims.ISSUER));
        }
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
     * @param path The path of the request the validator received
     * @param issuer The issuer of the validated token
     * @param marked Whether the request carried the ID token validation attribute
     */
    record Call(String path, @Nullable Object issuer, boolean marked) {
    }

    /**
     * Records every validation, running before the other validators so that a refusal does not hide a call.
     */
    @Requires(property = "spec.name", value = APP)
    @Order(Integer.MIN_VALUE)
    @Singleton
    static class MarkerRecorder implements GenericJwtClaimsValidator<HttpRequest<?>> {
        final List<Call> calls = new CopyOnWriteArrayList<>();
        final List<Boolean> markerAfterCallback = new CopyOnWriteArrayList<>();

        @Override
        public boolean validate(@NonNull Claims claims, @Nullable HttpRequest<?> request) {
            assertNotNull(request, "the validators must receive the request");
            calls.add(new Call(request.getPath(), claims.get(Claims.ISSUER), request.getAttribute(MARKER, Boolean.class).orElse(false)));
            return true;
        }
    }

    @Requires(property = "spec.name", value = APP)
    @ServerFilter(CALLBACK_PATH)
    static class CallbackMarkerFilter {
        private final MarkerRecorder recorder;

        CallbackMarkerFilter(MarkerRecorder recorder) {
            this.recorder = recorder;
        }

        @ResponseFilter
        void afterCallback(HttpRequest<?> request) {
            recorder.markerAfterCallback.add(request.getAttribute(MARKER).isPresent());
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

    @Requires(property = "spec.name", value = APP)
    @Controller("/")
    static class HomeController {
        @Secured(SecurityRule.IS_AUTHENTICATED)
        @Produces(MediaType.TEXT_PLAIN)
        @Get
        String index(Authentication authentication) {
            return authentication.getName();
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

        /**
         * Redeems a code of the form {@code <subject>:<nonce>} for an ID token of that subject carrying that nonce.
         */
        @Secured(SecurityRule.IS_ANONYMOUS)
        @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
        @Post("/token")
        HttpResponse<String> token(@Body("grant_type") String grantType,
                                   @Body("code") String code) throws JOSEException {
            int separator = code.indexOf(':');
            if (!"authorization_code".equals(grantType) || separator < 0) {
                return HttpResponse.badRequest("{\"error\":\"invalid_grant\"}").contentType(MediaType.APPLICATION_JSON_TYPE);
            }
            Instant now = Instant.now();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer(embeddedServer))
                .subject(code.substring(0, separator))
                .audience(CLIENT_ID)
                .claim("nonce", code.substring(separator + 1))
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
