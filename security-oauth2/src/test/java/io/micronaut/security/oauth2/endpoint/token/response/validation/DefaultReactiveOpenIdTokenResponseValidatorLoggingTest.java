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
package io.micronaut.security.oauth2.endpoint.token.response.validation;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jwt.JWT;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Order;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.context.ServerRequestContext;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.oauth2.client.DefaultOpenIdProviderMetadata;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import io.micronaut.security.oauth2.mock.MockOpenIdProvider;
import io.micronaut.security.token.Claims;
import io.micronaut.security.token.jwt.validator.GenericJwtClaimsValidator;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * When a generic claims validator refuses the ID token, an error names the provider and the refusing validator, but
 * never the token, its claims or the request.
 */
class DefaultReactiveOpenIdTokenResponseValidatorLoggingTest {
    private static final String SPEC_NAME = "DefaultReactiveOpenIdTokenResponseValidatorLoggingTest";
    private static final String CLIENT_NAME = "auth";
    private static final String CLIENT_ID = "relying-party";
    private static final String SUBJECT = "subject-value-fixture";
    private static final String CALLBACK_PATH = "/oauth/callback/" + CLIENT_NAME;

    private static MockOpenIdProvider provider;
    private static EmbeddedServer server;

    @BeforeAll
    static void start() {
        provider = MockOpenIdProvider.start();
        server = ApplicationContext.run(EmbeddedServer.class, Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.security.authentication", "cookie",
            "micronaut.security.token.jwt.signatures.secret.generator.secret", "pleaseChangeThisSecretForANewOne",
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".client-id", CLIENT_ID,
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".client-secret", "not-a-real-secret",
            "micronaut.security.oauth2.clients." + CLIENT_NAME + ".openid.issuer", provider.getIssuer()));
    }

    @AfterAll
    static void stop() {
        server.close();
        provider.close();
    }

    @Test
    void refusalIsLoggedWithTheProviderAndTheRefusingValidatorOnly() {
        RefusingValidator refusingValidator = server.getApplicationContext().getBean(RefusingValidator.class);
        LaterValidator laterValidator = server.getApplicationContext().getBean(LaterValidator.class);
        laterValidator.calls.set(0);
        String idToken = provider.signedJwt(claims -> claims.subject(SUBJECT).audience(CLIENT_ID));
        ListAppender<ILoggingEvent> appender = attachAppender();
        refusingValidator.refuse = true;
        Optional<JWT> jwt;
        try {
            jwt = validateDuringCallback(idToken);
        } finally {
            refusingValidator.refuse = false;
            detach(appender);
        }

        assertTrue(jwt.isEmpty(), "an ID token refused by a generic claims validator must be rejected");
        assertEquals(0, laterValidator.calls.get(), "the validators after the refusing one must not run");
        List<ILoggingEvent> errors = appender.list.stream().filter(event -> event.getLevel() == Level.ERROR).toList();
        assertEquals(1, errors.size());
        String message = errors.getFirst().getFormattedMessage();
        assertTrue(message.contains("[" + CLIENT_NAME + "]"), message);
        assertTrue(message.contains("[" + RefusingValidator.class.getName() + "]"), message);
        // The test configuration enables TRACE, whose pre-existing messages name the JWKS uri: check what is logged by default.
        for (ILoggingEvent event : appender.list.stream().filter(event -> event.getLevel().isGreaterOrEqual(Level.INFO)).toList()) {
            String logged = event.getFormattedMessage();
            assertFalse(logged.contains(idToken), "the ID token must not be logged");
            assertFalse(logged.contains(SUBJECT), "the claims must not be logged");
            assertFalse(logged.contains(CALLBACK_PATH), "the request URI must not be logged");
            assertFalse(logged.contains("http"), "no URI must be logged");
            assertNull(event.getThrowableProxy(), "no exception must be logged");
        }
    }

    @Test
    void noErrorIsLoggedWhenEveryValidatorAccepts() {
        LaterValidator laterValidator = server.getApplicationContext().getBean(LaterValidator.class);
        laterValidator.calls.set(0);
        ListAppender<ILoggingEvent> appender = attachAppender();
        Optional<JWT> jwt;
        try {
            jwt = validateDuringCallback(provider.signedJwt(claims -> claims.subject(SUBJECT).audience(CLIENT_ID)));
        } finally {
            detach(appender);
        }
        assertTrue(jwt.isPresent());
        assertEquals(1, laterValidator.calls.get());
        assertTrue(appender.list.stream().noneMatch(event -> event.getLevel() == Level.ERROR));
    }

    @Test
    void openIdClaimsRefusalLogsOneErrorWithoutNamingAGenericValidator() {
        LaterValidator laterValidator = server.getApplicationContext().getBean(LaterValidator.class);
        laterValidator.calls.set(0);
        List<String> errors = errorsDuring(() -> assertTrue(validateDuringCallback(
            provider.signedJwt(claims -> claims.subject(SUBJECT).audience("other-client")), null).isEmpty(),
            "an ID token issued to another client must be rejected"));
        assertEquals(1, laterValidator.calls.get(), "the generic claims validators run before the OpenID claims validators");
        assertEquals(List.of("JWT OpenID specific claims validation failed for provider [" + CLIENT_NAME + "]"), errors);
    }

    @Test
    void nonceMismatchIsRejectedAndLogged() {
        List<String> errors = errorsDuring(() -> assertTrue(validateDuringCallback(
            provider.signedJwt(claims -> claims.subject(SUBJECT).audience(CLIENT_ID).claim("nonce", "other-nonce")), "expected-nonce").isEmpty(),
            "an ID token carrying another nonce must be rejected"));
        assertEquals(List.of("Nonce validation failed for provider [" + CLIENT_NAME + "]"), errors);
    }

    @Test
    void matchingNonceIsAccepted() {
        List<String> errors = errorsDuring(() -> assertTrue(validateDuringCallback(
            provider.signedJwt(claims -> claims.subject(SUBJECT).audience(CLIENT_ID).claim("nonce", "expected-nonce")), "expected-nonce").isPresent()));
        assertTrue(errors.isEmpty());
    }

    /**
     * @return The formatted ERROR messages logged by the validator while the action ran
     */
    private static List<String> errorsDuring(Runnable action) {
        ListAppender<ILoggingEvent> appender = attachAppender();
        try {
            action.run();
        } finally {
            detach(appender);
        }
        return appender.list.stream().filter(event -> event.getLevel() == Level.ERROR).map(ILoggingEvent::getFormattedMessage).toList();
    }

    private static Optional<JWT> validateDuringCallback(String idToken) {
        return validateDuringCallback(idToken, null);
    }

    @SuppressWarnings("unchecked")
    private static Optional<JWT> validateDuringCallback(String idToken, @Nullable String nonce) {
        ApplicationContext context = server.getApplicationContext();
        ReactiveOpenIdTokenResponseValidator<JWT> validator = context.getBean(ReactiveOpenIdTokenResponseValidator.class);
        OauthClientConfiguration clientConfiguration = context.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT_NAME));
        DefaultOpenIdProviderMetadata metadata = context.getBean(DefaultOpenIdProviderMetadata.class, Qualifiers.byName(CLIENT_NAME));
        OpenIdTokenResponse response = new OpenIdTokenResponse();
        response.setAccessToken("access-token");
        response.setTokenType("bearer");
        response.setIdToken(idToken);
        return ServerRequestContext.with(HttpRequest.GET(CALLBACK_PATH), (Supplier<Optional<JWT>>) () ->
            Mono.from(validator.validate(clientConfiguration, metadata, response, nonce)).blockOptional());
    }

    private static ListAppender<ILoggingEvent> attachAppender() {
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger().addAppender(appender);
        return appender;
    }

    private static void detach(ListAppender<ILoggingEvent> appender) {
        logger().detachAppender(appender);
    }

    private static Logger logger() {
        return (Logger) LoggerFactory.getLogger(DefaultReactiveOpenIdTokenResponseValidator.class);
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Order(1)
    @Singleton
    static class RefusingValidator implements GenericJwtClaimsValidator<HttpRequest<?>> {
        volatile boolean refuse;

        @Override
        public boolean validate(Claims claims, @Nullable HttpRequest<?> request) {
            return !refuse;
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Order(2)
    @Singleton
    static class LaterValidator implements GenericJwtClaimsValidator<HttpRequest<?>> {
        final AtomicInteger calls = new AtomicInteger();

        @Override
        public boolean validate(Claims claims, @Nullable HttpRequest<?> request) {
            calls.incrementAndGet();
            return true;
        }
    }
}
