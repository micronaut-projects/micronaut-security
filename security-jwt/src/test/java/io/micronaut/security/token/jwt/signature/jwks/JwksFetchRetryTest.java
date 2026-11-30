package io.micronaut.security.token.jwt.signature.jwks;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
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
import io.micronaut.core.io.socket.SocketUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Produces;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import org.junit.jupiter.api.BeforeAll;
import org.slf4j.LoggerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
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

    static Stream<Arguments> expiringFetchers() {
        return Stream.of(
            arguments(CacheableJwkSetFetcher.class, Map.of("micronaut.caches.jwks.expire-after-write", "1s")),
            arguments(ReactorCacheJwkSetFetcher.class, Map.of("micronaut.security.token.jwt.signatures.jwks.foo.cache-expiration", 1)));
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

    /**
     * The scenario of the issue: the cached JWK Set expires and its refresh fails transiently while several requests wait on it.
     * Runs with the default retry settings.
     */
    @ParameterizedTest
    @MethodSource("expiringFetchers")
    void transientFailureOfTheRefreshIsSmoothedWithTheDefaults(Class<?> fetcherClass, Map<String, Object> fetcherConfig) throws Exception {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class, authServerConfig(0))) {
            KeysController keysController = authServer.getApplicationContext().getBean(KeysController.class);
            Map<String, Object> config = resourceServerConfig(authServer, fetcherConfig);
            try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config)) {
                assertInstanceOf(fetcherClass, server.getApplicationContext().getBean(JwkSetFetcher.class));
                BlockingHttpClient client = server.getApplicationContext().createBean(HttpClient.class, server.getURL()).toBlocking();

                assertEquals("Hello World", client.retrieve(HttpRequest.GET("/hello").bearerAuth(token)));
                long cachedAt = System.nanoTime();
                assertEquals(1, keysController.invocations.get());

                // the next request for the JWK Set fails once
                keysController.failuresRemaining.set(1);
                // wait for the cached JWK Set (1 second) to expire: setup, not an assertion
                Thread.sleep(Math.max(0, Duration.ofMillis(1200).minusNanos(System.nanoTime() - cachedAt).toMillis()));

                int callers = 5;
                ExecutorService executor = Executors.newFixedThreadPool(callers);
                try {
                    List<Future<String>> responses = new ArrayList<>();
                    for (int i = 0; i < callers; i++) {
                        responses.add(executor.submit(() -> client.retrieve(HttpRequest.GET("/hello").bearerAuth(token))));
                    }
                    for (Future<String> response : responses) {
                        assertEquals("Hello World", response.get(10, TimeUnit.SECONDS));
                    }
                } finally {
                    executor.shutdownNow();
                }
                // the failed refresh and one retry, shared by the concurrent requests
                assertEquals(3, keysController.invocations.get());
            }
        }
    }

    /**
     * Decision: every failure which the stock HTTP client reports as no response is retried, 4xx included.
     */
    @ParameterizedTest
    @ValueSource(ints = {404, 401, 503})
    void errorStatusIsRetried(int status) {
        assertRetriedThreeTimes(Map.of("jwks.failure-status", status));
    }

    @Test
    void readTimeoutIsRetried() {
        assertRetriedThreeTimes(Map.of("jwks.stall", true));
    }

    /**
     * The guide recommends a service-specific read timeout to keep the retried retrieval below the timeouts of front proxies.
     */
    @Test
    void serviceSpecificReadTimeoutBoundsEachAttempt() {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class, authServerConfig(ALWAYS_FAILING, Map.of("jwks.stall", true)))) {
            KeysController keysController = authServer.getApplicationContext().getBean(KeysController.class);
            Map<String, Object> config = resourceServerConfig(authServer, Map.of());
            config.put("micronaut.http.client.read-timeout", "30s");
            config.put("micronaut.http.services.foo.read-timeout", "200ms");
            config.put(RETRY_DELAY_PROPERTY, "20ms");
            try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config);
                 HttpClient httpClient = HttpClient.create(server.getURL(), testClientConfiguration())) {
                long start = System.nanoTime();
                assertUnauthorized(httpClient.toBlocking());
                long elapsed = System.nanoTime() - start;
                assertEquals(3, keysController.invocations.get());
                // three attempts cut at 200ms each, far below the 30 second global read timeout and retrieval timeout
                assertTrue(elapsed < Duration.ofSeconds(10).toNanos(), "took " + Duration.ofNanos(elapsed));
            }
        }
    }

    @Test
    void connectionRefusedIsRetried() {
        Logger logger = (Logger) LoggerFactory.getLogger(HttpClientJwksClient.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            Map<String, Object> config = new HashMap<>();
            config.put("spec.name", "JwksFetchRetryTest");
            config.put(RETRY_DELAY_PROPERTY, "20ms");
            config.put("micronaut.security.token.jwt.signatures.jwks.foo.url", "http://localhost:" + SocketUtils.findAvailableTcpPort() + "/keys");
            try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config)) {
                BlockingHttpClient client = server.getApplicationContext().createBean(HttpClient.class, server.getURL()).toBlocking();
                assertUnauthorized(client);
                // nothing listens on the port: the client's ERROR per attempt counts the attempts
                assertEquals(3, appender.list.size());
                // the back-off started after the last attempt
                assertUnauthorized(client);
                assertEquals(3, appender.list.size());
            }
        } finally {
            logger.detachAppender(appender);
        }
    }

    private static void assertRetriedThreeTimes(Map<String, Object> failureConfig) {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class, authServerConfig(ALWAYS_FAILING, failureConfig))) {
            KeysController keysController = authServer.getApplicationContext().getBean(KeysController.class);
            Map<String, Object> config = resourceServerConfig(authServer, Map.of());
            config.put("micronaut.http.client.read-timeout", "200ms");
            config.put(RETRY_DELAY_PROPERTY, "20ms");
            try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config);
                 HttpClient httpClient = HttpClient.create(server.getURL(), testClientConfiguration())) {
                // the short read timeout is for the JWKS client, not for the requests of the test
                BlockingHttpClient client = httpClient.toBlocking();
                assertUnauthorized(client);
                assertEquals(3, keysController.invocations.get(), "the first request and the 2 default retries");
            }
        }
    }

    /**
     * Disabling the retry must not need a working Micronaut Retry: its factory casts the scheduled executor, which an application may
     * have configured as another type.
     */
    @ParameterizedTest
    @MethodSource("fetchers")
    void disabledRetryDoesNotNeedMicronautRetry(Class<?> fetcherClass, Map<String, Object> fetcherConfig) {
        Map<String, Object> config = new HashMap<>(fetcherConfig);
        config.put("micronaut.executors.scheduled.type", "fixed");
        config.put(RETRY_ATTEMPTS_PROPERTY, 0);
        config.put("micronaut.security.token.jwt.signatures.jwks.foo.url", "http://localhost:1/keys");
        try (ApplicationContext context = ApplicationContext.run(config)) {
            assertInstanceOf(fetcherClass, context.getBean(JwkSetFetcher.class));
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
        }
    }

    private static DefaultHttpClientConfiguration testClientConfiguration() {
        DefaultHttpClientConfiguration configuration = new DefaultHttpClientConfiguration();
        configuration.setReadTimeout(Duration.ofSeconds(10));
        return configuration;
    }

    private static void assertUnauthorized(BlockingHttpClient client) {
        HttpRequest<?> request = HttpRequest.GET("/hello").bearerAuth(token);
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class, () -> client.retrieve(request));
        assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
    }

    private static Map<String, Object> authServerConfig(int failures) {
        return authServerConfig(failures, Map.of());
    }

    private static Map<String, Object> authServerConfig(int failures, Map<String, Object> failureConfig) {
        Map<String, Object> config = new HashMap<>(failureConfig);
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
     * Fails the next {@code failuresRemaining} requests, initially {@code jwks.failures}, then answers the JWK Set.
     * A failure answers {@code jwks.failure-status} (500 by default), or never answers when {@code jwks.stall} is true.
     */
    @Requires(property = "spec.name", value = "JwksFetchRetryTestAuthServer")
    @Controller("/keys")
    static class KeysController {
        final AtomicInteger invocations = new AtomicInteger();
        final AtomicInteger failuresRemaining;
        private final String jwksJson;
        private final HttpStatus failureStatus;
        private final boolean stall;

        KeysController(Environment environment) {
            this.jwksJson = environment.getRequiredProperty("jwks.json", String.class);
            this.failuresRemaining = new AtomicInteger(environment.getRequiredProperty("jwks.failures", Integer.class));
            this.failureStatus = HttpStatus.valueOf(environment.getProperty("jwks.failure-status", Integer.class).orElse(500));
            this.stall = environment.getProperty("jwks.stall", Boolean.class).orElse(false);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Produces(MediaType.APPLICATION_JSON)
        @Get
        Mono<HttpResponse<String>> keys() {
            invocations.incrementAndGet();
            if (failuresRemaining.getAndUpdate(remaining -> Math.max(0, remaining - 1)) == 0) {
                return Mono.just(HttpResponse.ok(jwksJson));
            }
            // a stalled response outlives the resource server's read timeout; the auth server is closed by the test
            return stall ? Mono.never() : Mono.just(HttpResponse.status(failureStatus));
        }
    }
}
