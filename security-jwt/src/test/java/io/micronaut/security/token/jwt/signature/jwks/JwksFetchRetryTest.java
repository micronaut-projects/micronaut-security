package io.micronaut.security.token.jwt.signature.jwks;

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
import io.micronaut.context.env.Environment;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Produces;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/**
 * A transient failure of the JWKS endpoint is retried before the token is rejected and the failure back-off starts.
 */
class JwksFetchRetryTest {

    private static final String RETRY_ATTEMPTS_PROPERTY = JwksClientConfigurationProperties.RetryConfigurationProperties.PREFIX + ".attempts";
    private static final String RETRY_DELAY_PROPERTY = JwksClientConfigurationProperties.RetryConfigurationProperties.PREFIX + ".delay";
    private static final String HTTP_CLIENT_ENABLED_PROPERTY = JwksClientConfigurationProperties.PREFIX + ".http-client.enabled";
    private static final int ALWAYS_FAILING = Integer.MAX_VALUE;

    private static RSAKey rsaKey;
    private static String token;

    @BeforeAll
    static void setUp() throws JOSEException {
        rsaKey = new RSAKeyGenerator(2048).keyID("test-kid").algorithm(JWSAlgorithm.RS256).generate();
        token = signedJwt(rsaKey);
    }

    static Stream<Arguments> fetchers() {
        return Stream.of(
            arguments(CacheableJwkSetFetcher.class, Map.of("micronaut.caches.jwks.expire-after-write", "1h")),
            arguments(ReactorCacheJwkSetFetcher.class, Map.of()));
    }

    @ParameterizedTest
    @MethodSource("fetchers")
    void transientFailureIsSmoothedByTheRetry(Class<?> fetcherClass, Map<String, Object> fetcherConfig) {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class, authServerConfig(1))) {
            KeysController keysController = authServer.getApplicationContext().getBean(KeysController.class);
            Map<String, Object> config = resourceServerConfig(authServer, fetcherConfig);
            config.put(RETRY_ATTEMPTS_PROPERTY, 2);
            config.put(RETRY_DELAY_PROPERTY, "50ms");
            try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config)) {
                assertInstanceOf(fetcherClass, server.getApplicationContext().getBean(JwkSetFetcher.class));
                BlockingHttpClient client = server.getApplicationContext().createBean(HttpClient.class, server.getURL()).toBlocking();

                assertEquals("Hello World", client.retrieve(HttpRequest.GET("/hello").bearerAuth(token)));
                assertEquals(2, keysController.invocations.get(), "the failed request is retried once");

                // the JWK Set is cached
                assertEquals("Hello World", client.retrieve(HttpRequest.GET("/hello").bearerAuth(token)));
                assertEquals(2, keysController.invocations.get());
            }
        }
    }

    @ParameterizedTest
    @MethodSource("fetchers")
    void exhaustedRetriesRejectTheTokenAndStartTheBackoff(Class<?> fetcherClass, Map<String, Object> fetcherConfig) {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class, authServerConfig(ALWAYS_FAILING))) {
            KeysController keysController = authServer.getApplicationContext().getBean(KeysController.class);
            Map<String, Object> config = resourceServerConfig(authServer, fetcherConfig);
            config.put(RETRY_ATTEMPTS_PROPERTY, 2);
            config.put(RETRY_DELAY_PROPERTY, "20ms");
            try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config)) {
                assertInstanceOf(fetcherClass, server.getApplicationContext().getBean(JwkSetFetcher.class));
                BlockingHttpClient client = server.getApplicationContext().createBean(HttpClient.class, server.getURL()).toBlocking();

                assertUnauthorized(client);
                assertEquals(3, keysController.invocations.get(), "the first request and 2 retries");
                for (int i = 0; i < 4; i++) {
                    assertUnauthorized(client);
                }
                assertEquals(3, keysController.invocations.get(), "no request while the failure back-off lasts");
            }
        }
    }

    @ParameterizedTest
    @MethodSource("fetchers")
    void resourceRetrieverClientIsRetried(Class<?> fetcherClass, Map<String, Object> fetcherConfig) {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class, authServerConfig(1))) {
            KeysController keysController = authServer.getApplicationContext().getBean(KeysController.class);
            Map<String, Object> config = resourceServerConfig(authServer, fetcherConfig);
            config.put(HTTP_CLIENT_ENABLED_PROPERTY, false);
            config.put(RETRY_ATTEMPTS_PROPERTY, 2);
            config.put(RETRY_DELAY_PROPERTY, "50ms");
            try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config)) {
                assertInstanceOf(fetcherClass, server.getApplicationContext().getBean(JwkSetFetcher.class));
                assertInstanceOf(ResourceRetrieverJwksClient.class, server.getApplicationContext().getBean(JwksClient.class));
                BlockingHttpClient client = server.getApplicationContext().createBean(HttpClient.class, server.getURL()).toBlocking();

                // the blocking client is retried from a non-blocking thread: it must move its work to its own scheduler
                assertEquals("Hello World", client.retrieve(HttpRequest.GET("/hello").bearerAuth(token)));
                assertEquals(2, keysController.invocations.get());
            }
        }
    }

    @ParameterizedTest
    @MethodSource("fetchers")
    void retryCanBeDisabled(Class<?> fetcherClass, Map<String, Object> fetcherConfig) {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class, authServerConfig(1))) {
            KeysController keysController = authServer.getApplicationContext().getBean(KeysController.class);
            Map<String, Object> config = resourceServerConfig(authServer, fetcherConfig);
            config.put(RETRY_ATTEMPTS_PROPERTY, 0);
            try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config)) {
                assertInstanceOf(fetcherClass, server.getApplicationContext().getBean(JwkSetFetcher.class));
                BlockingHttpClient client = server.getApplicationContext().createBean(HttpClient.class, server.getURL()).toBlocking();

                assertUnauthorized(client);
                assertEquals(1, keysController.invocations.get());
            }
        }
    }

    @Test
    void retryPropertiesBind() {
        Map<String, Object> config = Map.of(
            RETRY_ATTEMPTS_PROPERTY, 5,
            RETRY_DELAY_PROPERTY, "2s");
        try (ApplicationContext context = ApplicationContext.run(config)) {
            JwksClientConfiguration configuration = context.getBean(JwksClientConfiguration.class);
            assertEquals(5, configuration.getRetryAttempts());
            assertEquals(Duration.ofSeconds(2), configuration.getRetryDelay());
        }
    }

    @Test
    void retryIsOnByDefault() {
        try (ApplicationContext context = ApplicationContext.run()) {
            JwksClientConfiguration configuration = context.getBean(JwksClientConfiguration.class);
            assertEquals(2, configuration.getRetryAttempts());
            assertEquals(Duration.ofMillis(500), configuration.getRetryDelay());
            assertEquals(JwksClientConfigurationProperties.DEFAULT_RETRY_ATTEMPTS, configuration.getRetryAttempts());
            assertEquals(JwksClientConfigurationProperties.DEFAULT_RETRY_DELAY, configuration.getRetryDelay());
        }
    }

    private static void assertUnauthorized(BlockingHttpClient client) {
        HttpRequest<?> request = HttpRequest.GET("/hello").bearerAuth(token);
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class, () -> client.retrieve(request));
        assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
    }

    private static Map<String, Object> authServerConfig(int failures) {
        Map<String, Object> config = new HashMap<>();
        config.put("spec.name", "JwksFetchRetryTestAuthServer");
        config.put("jwks.json", new JWKSet(rsaKey.toPublicJWK()).toString(true));
        config.put("jwks.failures", failures);
        return config;
    }

    private static Map<String, Object> resourceServerConfig(EmbeddedServer authServer, Map<String, Object> fetcherConfig) {
        Map<String, Object> config = new HashMap<>(fetcherConfig);
        config.put("spec.name", "JwksFetchRetryTest");
        config.put("micronaut.http.client.read-timeout", "5s");
        config.put("micronaut.security.token.jwt.signatures.jwks.foo.url", "http://localhost:" + authServer.getPort() + "/keys");
        return config;
    }

    private static String signedJwt(RSAKey rsaKey) throws JOSEException {
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
            .subject("sherlock")
            .issueTime(Date.from(Instant.now()))
            .expirationTime(Date.from(Instant.now().plusSeconds(300)))
            .build();
        SignedJWT signedJWT = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.getKeyID()).build(), claimsSet);
        signedJWT.sign(new RSASSASigner(rsaKey.toPrivateKey()));
        return signedJWT.serialize();
    }

    @Requires(property = "spec.name", value = "JwksFetchRetryTest")
    @Controller("/hello")
    static class HelloController {
        @Secured(SecurityRule.IS_AUTHENTICATED)
        @Produces(MediaType.TEXT_PLAIN)
        @Get
        String index() {
            return "Hello World";
        }
    }

    /**
     * Answers 500 for the first {@code jwks.failures} requests, then the JWK Set.
     */
    @Requires(property = "spec.name", value = "JwksFetchRetryTestAuthServer")
    @Controller("/keys")
    static class KeysController {
        final AtomicInteger invocations = new AtomicInteger();
        private final String jwksJson;
        private final int failures;

        KeysController(Environment environment) {
            this.jwksJson = environment.getRequiredProperty("jwks.json", String.class);
            this.failures = environment.getRequiredProperty("jwks.failures", Integer.class);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Produces(MediaType.APPLICATION_JSON)
        @Get
        HttpResponse<String> keys() {
            return invocations.incrementAndGet() <= failures ? HttpResponse.serverError() : HttpResponse.ok(jwksJson);
        }
    }
}
