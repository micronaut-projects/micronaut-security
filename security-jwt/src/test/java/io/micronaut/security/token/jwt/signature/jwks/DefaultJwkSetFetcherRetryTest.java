package io.micronaut.security.token.jwt.signature.jwks;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import io.micronaut.retry.RetryOperationsFactory;
import io.micronaut.retry.RetryPolicy;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import org.slf4j.LoggerFactory;
import reactor.core.Disposable;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * A failed JWK Set request is retried with Micronaut Retry before the failure back-off starts.
 */
class DefaultJwkSetFetcherRetryTest {

    private static final String URL = "http://localhost/keys";
    private static final String PROVIDER = "foo";
    private static final Duration SHORT_DELAY = Duration.ofMillis(20);
    private static final Duration WAIT = Duration.ofSeconds(10);
    private static final String SOURCE = URL + " for provider " + PROVIDER;
    private static final String REJECTED_FOR_10S = "tokens which need this JWK Set are rejected for 10s (micronaut.security.token.jwt.signatures.jwks-client.failure-backoff)";

    private static ScheduledExecutorService scheduler;
    private static RetryOperationsFactory retryOperationsFactory;
    private static String jwks;

    @BeforeAll
    static void setUp() throws Exception {
        // required by the factory; the publisher retries used by the fetcher schedule their delays with Reactor, not on this executor
        scheduler = Executors.newSingleThreadScheduledExecutor();
        retryOperationsFactory = RetryOperationsFactory.create(scheduler);
        jwks = new JWKSet(new RSAKeyGenerator(2048).keyID("test-kid").algorithm(JWSAlgorithm.RS256).generate().toPublicJWK()).toString(true);
    }

    @AfterAll
    static void tearDown() {
        scheduler.shutdownNow();
    }

    @Test
    void emptyResultIsRetried() {
        CountingJwksClient client = new CountingJwksClient(n -> n == 1 ? Mono.empty() : Mono.just(jwks));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        assertKeySet(fetch(fetcher));
        assertEquals(2, client.invocations.get());
        // the retrieval succeeded, no back-off was recorded: a later fetch requests the JWK Set again
        fetchUntilInvocations(fetcher, client, 3);
    }

    @Test
    void errorSignalIsRetried() {
        CountingJwksClient client = new CountingJwksClient(n -> n == 1 ? Mono.error(new IllegalStateException("boom")) : Mono.just(jwks));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        assertKeySet(fetch(fetcher));
        assertEquals(2, client.invocations.get());
        fetchUntilInvocations(fetcher, client, 3);
    }

    @Test
    void clientThrowingSynchronouslyIsRetried() {
        CountingJwksClient client = new CountingJwksClient(n -> {
            if (n == 1) {
                throw new IllegalStateException("thrown before returning a publisher");
            }
            return Mono.just(jwks);
        });
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        assertKeySet(fetch(fetcher));
        assertEquals(2, client.invocations.get());
    }

    @Test
    void clientTimeoutIsRetried() {
        // a JwksClient signalling its own timeout as an error
        CountingJwksClient client = new CountingJwksClient(n -> n == 1 ? Mono.<String>never().timeout(Duration.ofMillis(50)) : Mono.just(jwks));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        assertKeySet(fetch(fetcher));
        assertEquals(2, client.invocations.get());
    }

    @Test
    void delayIsHonouredBetweenAttempts() {
        Duration delay = Duration.ofMillis(300);
        List<Long> invokedAt = new CopyOnWriteArrayList<>();
        CountingJwksClient client = new CountingJwksClient(n -> {
            invokedAt.add(System.nanoTime());
            return n == 1 ? Mono.empty() : Mono.just(jwks);
        });
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, delay));
        assertKeySet(fetch(fetcher));
        assertEquals(2, invokedAt.size());
        long elapsed = invokedAt.get(1) - invokedAt.get(0);
        assertTrue(elapsed >= delay.toNanos(), "the retry must wait for the delay, waited " + Duration.ofNanos(elapsed));
    }

    @Test
    void exhaustedRetriesRecordTheFailure() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        FakeClock clock = new FakeClock();
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY), clock);
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(3, client.invocations.get(), "2 retries after the first request");
        // the back-off starts once the retries are exhausted
        for (int i = 0; i < 5; i++) {
            assertTrue(fetch(fetcher).isEmpty());
        }
        assertEquals(3, client.invocations.get());
        clock.advance(Duration.ofSeconds(10));
        fetchUntilInvocations(fetcher, client, 6);
    }

    @Test
    void exhaustedRetriesOfAnErrorAreLoggedOnce() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.error(new IllegalStateException("boom " + n)));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        List<ILoggingEvent> events = captureLogs(() -> assertTrue(fetch(fetcher).isEmpty()));
        assertEquals(3, client.invocations.get());
        assertEquals(List.of(
            "JWK Set request 1 of 3 to " + SOURCE + " failed, retrying in 20ms: java.lang.IllegalStateException: boom 1",
            "JWK Set request 2 of 3 to " + SOURCE + " failed, retrying in 20ms: java.lang.IllegalStateException: boom 2",
            "JWK Set retrieval from " + SOURCE + " failed after 3 attempts, last attempt: java.lang.IllegalStateException: boom 3; " + REJECTED_FOR_10S),
            messages(events));
        assertEquals(List.of(Level.DEBUG, Level.DEBUG, Level.WARN), levels(events));
    }

    @Test
    void errorFollowedByEmptyResultsIsLoggedAsAWarning() {
        CountingJwksClient client = new CountingJwksClient(n -> n == 1 ? Mono.error(new IllegalStateException("bad TLS config")) : Mono.empty());
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        List<ILoggingEvent> events = captureLogs(() -> assertTrue(fetch(fetcher).isEmpty()));
        assertEquals(3, client.invocations.get());
        assertEquals(List.of(Level.DEBUG, Level.DEBUG, Level.WARN), levels(events));
        assertTrue(messages(events).get(1).endsWith("no response, see the JWKS client log"));
        // the earlier error reaches WARN although the last attempt completed empty
        String warn = messages(events).get(2);
        assertTrue(warn.contains("failed after 3 attempts, last attempt: no response"), warn);
        assertTrue(warn.contains("last error (attempt 1): java.lang.IllegalStateException: bad TLS config"), warn);
        // the failure is recorded
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(3, client.invocations.get());
    }

    @Test
    void exhaustedRetriesOfAnEmptyResultAreLoggedOnceAsAWarning() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        JwksClientConfigurationProperties configuration = configuration(1, Duration.ofMillis(1500));
        configuration.setFailureBackoff(Duration.ZERO);
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration);
        List<ILoggingEvent> events = captureLogs(() -> assertTrue(Mono.from(fetcher.fetch(null, URL)).blockOptional(WAIT).isEmpty()));
        assertEquals(2, client.invocations.get());
        assertEquals(List.of(Level.DEBUG, Level.WARN), levels(events));
        // no provider name is logged when there is none, and a delay which is not whole seconds reads in milliseconds
        assertTrue(messages(events).stream().noneMatch(message -> message.contains("provider")), messages(events).toString());
        assertTrue(messages(events).getFirst().contains("request 1 of 2 to " + URL + " failed, retrying in 1500ms"), messages(events).getFirst());
        assertTrue(messages(events).get(1).endsWith("the failure back-off is disabled"), messages(events).get(1));
    }

    @Test
    void successAfterARetryIsLogged() {
        CountingJwksClient client = new CountingJwksClient(n -> n < 3 ? Mono.empty() : Mono.just(jwks));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        List<ILoggingEvent> events = captureLogs(() -> assertKeySet(fetch(fetcher)));
        assertEquals(Level.DEBUG, events.getLast().getLevel());
        assertTrue(messages(events).getLast().startsWith("JWK Set retrieved from " + SOURCE + " on attempt 3 of 3"), messages(events).getLast());
        assertTrue(events.stream().noneMatch(event -> event.getLevel().isGreaterOrEqual(Level.WARN)));
    }

    @Test
    void successOnTheFirstAttemptIsNotLogged() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.just(jwks));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        assertEquals(List.of(), captureLogs(() -> assertKeySet(fetch(fetcher))));
    }

    @Test
    void retrievalTimeoutIsLoggedWithItsSetting() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.never());
        JwksClientConfigurationProperties configuration = configuration(2, SHORT_DELAY);
        configuration.setRetrievalTimeout(Duration.ofMillis(200));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration);
        List<ILoggingEvent> events = captureLogs(() -> assertTrue(fetch(fetcher).isEmpty()));
        assertEquals(List.of(Level.WARN), levels(events));
        String warn = messages(events).getFirst();
        assertTrue(warn.contains("did not complete within 200ms, retries included"), warn);
        assertTrue(warn.contains("micronaut.security.token.jwt.signatures.jwks-client.retrieval-timeout"), warn);
    }

    @Test
    void retrievalTimeoutWithoutRetryIsLoggedWithItsSetting() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.never());
        JwksClientConfigurationProperties configuration = configuration(0, SHORT_DELAY);
        configuration.setRetrievalTimeout(Duration.ofMillis(200));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration);
        List<ILoggingEvent> events = captureLogs(() -> assertTrue(fetch(fetcher).isEmpty()));
        assertEquals(List.of(Level.WARN), levels(events));
        String warn = messages(events).getFirst();
        assertTrue(warn.contains("did not complete within 200ms (micronaut.security.token.jwt.signatures.jwks-client.retrieval-timeout)"), warn);
        assertFalse(warn.contains("retries"), warn);
    }

    @Test
    void retryConfiguredWithoutMicronautRetryIsLoggedAtConstruction() {
        List<ILoggingEvent> events = captureLogs(() -> new DefaultJwkSetFetcher(new CountingJwksClient(n -> Mono.empty()), configuration(2, SHORT_DELAY)));
        assertEquals(List.of(Level.DEBUG), levels(events));
        assertTrue(messages(events).getFirst().contains("does not retry a failed JWK Set retrieval although 2 retries are configured"), messages(events).getFirst());
        assertEquals(List.of(), captureLogs(() -> new DefaultJwkSetFetcher(new CountingJwksClient(n -> Mono.empty()), configuration(0, SHORT_DELAY))));
    }

    @Test
    void zeroAttemptsDisableTheRetry() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(0, SHORT_DELAY));
        assertTrue(fetch(fetcher).isEmpty());
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
    }

    @Test
    void negativeAttemptsDisableTheRetry() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(-1, SHORT_DELAY));
        assertTrue(fetch(fetcher).isEmpty());
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
    }

    @Test
    void attemptsAboveTheMaximumAreCapped() {
        AtomicReference<RetryPolicy> policy = new AtomicReference<>();
        RetryOperationsFactory capturing = retryPolicy -> {
            policy.set(retryPolicy);
            return retryOperationsFactory.createRetryOperations(retryPolicy);
        };
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        List<ILoggingEvent> events = captureLogs(() -> new DefaultJwkSetFetcher(client, configuration(Integer.MAX_VALUE, SHORT_DELAY), capturing));
        assertEquals(10, policy.get().maxAttempts());
        assertEquals(List.of(Level.WARN), levels(events));
        String warn = messages(events).getFirst();
        assertTrue(warn.contains(Integer.MAX_VALUE + " retries"), warn);
        assertTrue(warn.contains("micronaut.security.token.jwt.signatures.jwks-client.retry.attempts"), warn);
        assertTrue(warn.contains("at most 10 times"), warn);
        // the maximum itself is accepted silently
        assertEquals(List.of(), captureLogs(() -> new DefaultJwkSetFetcher(client, configuration(10, SHORT_DELAY), capturing)));
        assertEquals(10, policy.get().maxAttempts());
    }

    /**
     * Micronaut Retry nests one subscriber chain per retry: depending on the thread stack size, a few hundred to a few thousand
     * immediate retries overflow it and the shared retrieval never terminates. Whether 5000 uncapped retries hang depends on the
     * stack of the test JVM, so the cap is asserted through the number of requests.
     */
    @Test
    void manyImmediateRetriesStillTerminate() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        JwksClientConfigurationProperties configuration = configuration(5000, Duration.ZERO);
        configuration.setRetrievalTimeout(Duration.ofSeconds(2));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration);
        assertTrue(Mono.from(fetcher.fetch(PROVIDER, URL)).blockOptional(Duration.ofSeconds(5)).isEmpty());
        assertEquals(11, client.invocations.get());
        // the failure is recorded
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(11, client.invocations.get());
    }

    @Test
    void retriesWithoutRetrievalTimeoutAreWarnedAtConstruction() {
        JwksClientConfigurationProperties configuration = configuration(2, Duration.ofMillis(500));
        configuration.setRetrievalTimeout(Duration.ZERO);
        List<ILoggingEvent> events = captureLogs(() -> fetcher(new CountingJwksClient(n -> Mono.empty()), configuration));
        assertEquals(List.of(Level.WARN), levels(events));
        String warn = messages(events).getFirst();
        assertTrue(warn.contains("without a retrieval timeout (micronaut.security.token.jwt.signatures.jwks-client.retrieval-timeout)"), warn);
        assertTrue(warn.contains("all 3 attempts and their delays of 500ms each"), warn);
    }

    @Test
    void delaysReachingTheRetrievalTimeoutAreWarnedAtConstruction() {
        JwksClientConfigurationProperties reaching = configuration(2, Duration.ofSeconds(15));
        List<ILoggingEvent> events = captureLogs(() -> fetcher(new CountingJwksClient(n -> Mono.empty()), reaching));
        assertEquals(List.of(Level.WARN), levels(events));
        String warn = messages(events).getFirst();
        assertTrue(warn.contains("(2 x 15s) reach the retrieval timeout (30s)"), warn);
        // just below the retrieval timeout: no warning, and none with the defaults
        assertEquals(List.of(), captureLogs(() -> fetcher(new CountingJwksClient(n -> Mono.empty()), configuration(2, Duration.ofSeconds(14)))));
        assertEquals(List.of(), captureLogs(() -> fetcher(new CountingJwksClient(n -> Mono.empty()), new JwksClientConfigurationProperties())));
    }

    @Test
    void hugeDelayIsWarnedWithoutOverflowing() {
        JwksClientConfigurationProperties configuration = configuration(10, Duration.ofSeconds(Long.MAX_VALUE));
        List<ILoggingEvent> events = captureLogs(() -> fetcher(new CountingJwksClient(n -> Mono.empty()), configuration));
        assertEquals(List.of(Level.WARN), levels(events));
        assertTrue(messages(events).getFirst().contains("(10 x " + Long.MAX_VALUE + "s)"), messages(events).getFirst());
    }

    @Test
    void lineBreaksInFailuresAreNotLogged() {
        CountingJwksClient client = new CountingJwksClient(n -> n == 1
            ? Mono.error(new IllegalStateException("first\nWARN forged line"))
            : Mono.error(new IllegalStateException("second\r\nWARN forged line")));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(1, SHORT_DELAY));
        List<ILoggingEvent> events = captureLogs(() -> assertTrue(fetch(fetcher).isEmpty()));
        assertEquals(2, events.size());
        for (String message : messages(events)) {
            assertFalse(message.contains("\n") || message.contains("\r"), message);
        }
        assertTrue(messages(events).getFirst().endsWith("first_WARN forged line"), messages(events).getFirst());
        assertTrue(messages(events).get(1).contains("second__WARN forged line"), messages(events).get(1));
    }

    @Test
    void negativeDelayRetriesWithoutDelay() {
        AtomicReference<RetryPolicy> policy = new AtomicReference<>();
        RetryOperationsFactory capturing = retryPolicy -> {
            policy.set(retryPolicy);
            return retryOperationsFactory.createRetryOperations(retryPolicy);
        };
        CountingJwksClient client = new CountingJwksClient(n -> n == 1 ? Mono.empty() : Mono.just(jwks));
        DefaultJwkSetFetcher fetcher = new DefaultJwkSetFetcher(client, configuration(2, Duration.ofSeconds(-1)), capturing);
        // Micronaut Retry rejects a negative delay: without the clamp the fetcher cannot be created
        assertEquals(Duration.ZERO, policy.get().delay());
        assertKeySet(fetch(fetcher));
        assertEquals(2, client.invocations.get());
    }

    @Test
    void throwableWhichIsNotAnExceptionIsNotRetried() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.error(new AssertionError("not an exception")));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        List<ILoggingEvent> events = captureLogs(() -> assertTrue(fetch(fetcher).isEmpty()));
        assertEquals(1, client.invocations.get());
        // no retry announced at DEBUG, one WARN
        assertEquals(List.of(Level.WARN), levels(events));
        String warn = messages(events).getFirst();
        assertTrue(warn.contains("failed after 1 attempt, last attempt: java.lang.AssertionError: not an exception"), warn);
        // the failure is recorded
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
    }

    @Test
    void zeroDelayRetriesWithoutDelay() {
        CountingJwksClient client = new CountingJwksClient(n -> n == 1 ? Mono.empty() : Mono.just(jwks));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, Duration.ZERO));
        assertKeySet(fetch(fetcher));
        assertEquals(2, client.invocations.get());
    }

    @Test
    void retryPolicyIsAFixedDelayWithTheConfiguredRetries() {
        AtomicReference<RetryPolicy> policy = new AtomicReference<>();
        RetryOperationsFactory capturing = retryPolicy -> {
            policy.set(retryPolicy);
            return retryOperationsFactory.createRetryOperations(retryPolicy);
        };
        new DefaultJwkSetFetcher(new CountingJwksClient(n -> Mono.empty()), configuration(4, Duration.ofMillis(750)), capturing);
        assertNotNull(policy.get());
        assertEquals(4, policy.get().maxAttempts());
        assertEquals(Duration.ofMillis(750), policy.get().delay());
        assertTrue(policy.get().getMaxDelay().isEmpty());
        assertEquals(1, policy.get().multiplier());
        assertEquals(0, policy.get().jitter());
        assertEquals(Exception.class, policy.get().capturedException());
    }

    @Test
    void unparseableResponseIsNotRetried() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.just("<html>not a jwks</html>"));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
        // the failure is recorded
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
    }

    @Test
    void jwksWithoutKeysIsNotRetried() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.just("{\"keys\":[]}"));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
    }

    @Test
    void concurrentFetchesShareTheRetriedRetrieval() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountingJwksClient client = new CountingJwksClient(n -> Mono.fromCallable(() -> {
            if (n == 1) {
                release.await(10, TimeUnit.SECONDS);
                throw new IllegalStateException("slow failure");
            }
            return jwks;
        }).subscribeOn(Schedulers.boundedElastic()));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        int callers = 10;
        ExecutorService executor = Executors.newFixedThreadPool(callers);
        try {
            List<Future<Optional<JWKSet>>> results = new ArrayList<>();
            for (int i = 0; i < callers; i++) {
                results.add(executor.submit(() -> fetch(fetcher)));
            }
            awaitTrue(() -> client.invocations.get() == 1);
            release.countDown();
            for (Future<Optional<JWKSet>> result : results) {
                assertKeySet(result.get(10, TimeUnit.SECONDS));
            }
            assertEquals(2, client.invocations.get());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void callerArrivingDuringARetryJoinsTheRetriedRetrieval() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountingJwksClient client = new CountingJwksClient(n -> n == 1
            ? Mono.empty()
            : Mono.fromCallable(() -> {
                release.await(10, TimeUnit.SECONDS);
                return jwks;
            }).subscribeOn(Schedulers.boundedElastic()));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, SHORT_DELAY));
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<Optional<JWKSet>> first = executor.submit(() -> fetch(fetcher));
            // attempt 1 failed and the retry is held: the retried retrieval is in flight
            awaitTrue(() -> client.invocations.get() == 2);
            CountDownLatch subscribed = new CountDownLatch(1);
            Future<Optional<JWKSet>> second = executor.submit(() -> Mono.from(fetcher.fetch(PROVIDER, URL))
                .doOnSubscribe(subscription -> subscribed.countDown())
                .blockOptional(WAIT));
            assertTrue(subscribed.await(10, TimeUnit.SECONDS));
            release.countDown();
            assertKeySet(first.get(10, TimeUnit.SECONDS));
            assertKeySet(second.get(10, TimeUnit.SECONDS));
            // a second caller starting its own retrieval would have made a third request
            assertEquals(2, client.invocations.get());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void cancelledCallerDoesNotStopTheRetriesAndTheFailureIsRecorded() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration(2, Duration.ofMillis(200)));
        Disposable caller = Mono.from(fetcher.fetch(PROVIDER, URL)).subscribe();
        awaitTrue(() -> client.invocations.get() == 1);
        // cancel during the delay before the first retry
        caller.dispose();
        awaitTrue(() -> client.invocations.get() == 3);
        // this caller joins the in-flight retrieval or is backing off: either way no new request is made
        assertTrue(fetch(fetcher).isEmpty());
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(3, client.invocations.get());
    }

    @Test
    void retrievalTimeoutIsNotRetried() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.never());
        JwksClientConfigurationProperties configuration = configuration(2, SHORT_DELAY);
        configuration.setRetrievalTimeout(Duration.ofMillis(200));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration);
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
    }

    @Test
    void retrievalTimeoutBoundsTheRetriesAndTheirDelays() throws InterruptedException {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        JwksClientConfigurationProperties configuration = configuration(2, Duration.ofMillis(600));
        configuration.setRetrievalTimeout(Duration.ofMillis(100));
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration);
        long start = System.nanoTime();
        assertTrue(fetch(fetcher).isEmpty());
        assertTrue(System.nanoTime() - start < Duration.ofMillis(600).toNanos(), "the timeout fires during the first delay");
        assertEquals(1, client.invocations.get());
        // the pending retry was cancelled with the retrieval: nothing happens once its delay would have elapsed.
        // An absence can only be observed by waiting; the wait is bounded by the delay.
        Thread.sleep(800);
        assertEquals(1, client.invocations.get());
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
    }

    @Test
    void configurationWrittenBeforeTheRetryDoesNotRetry() {
        JwksClientConfiguration configuration = new JwksClientConfiguration() {
            @Override
            public Duration getFailureBackoff() {
                return Duration.ofMinutes(5);
            }

            @Override
            public Duration getRetrievalTimeout() {
                return Duration.ofSeconds(30);
            }
        };
        assertEquals(0, configuration.getRetryAttempts());
        assertEquals(Duration.ZERO, configuration.getRetryDelay());
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        DefaultJwkSetFetcher fetcher = fetcher(client, configuration);
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
    }

    @Test
    void publicConstructorDoesNotRetry() {
        CountingJwksClient client = new CountingJwksClient(n -> Mono.empty());
        DefaultJwkSetFetcher fetcher = new DefaultJwkSetFetcher(client, configuration(2, SHORT_DELAY));
        assertTrue(fetch(fetcher).isEmpty());
        assertEquals(1, client.invocations.get());
    }

    private static void assertKeySet(Optional<JWKSet> jwkSet) {
        assertTrue(jwkSet.isPresent());
        assertFalse(jwkSet.get().isEmpty());
    }

    /**
     * Captures the events logged by the fetcher, at DEBUG and above, while the action runs.
     */
    private static List<ILoggingEvent> captureLogs(Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(DefaultJwkSetFetcher.class);
        Level originalLevel = logger.getLevel();
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        logger.setLevel(Level.DEBUG);
        try {
            action.run();
            return List.copyOf(appender.list);
        } finally {
            logger.detachAppender(appender);
            logger.setLevel(originalLevel);
        }
    }

    private static List<Level> levels(List<ILoggingEvent> events) {
        return events.stream().map(ILoggingEvent::getLevel).toList();
    }

    private static List<String> messages(List<ILoggingEvent> events) {
        return events.stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    /**
     * Fetches until the client was invoked the expected number of times. A fetch arriving right after a retrieval completed, before
     * it is removed from the in-flight retrievals, shares its outcome instead of starting a new retrieval.
     */
    private static void fetchUntilInvocations(DefaultJwkSetFetcher fetcher, CountingJwksClient client, int expected) {
        awaitTrue(() -> {
            fetch(fetcher);
            return client.invocations.get() >= expected;
        });
        assertEquals(expected, client.invocations.get());
    }

    private static void awaitTrue(BooleanSupplier condition) {
        long deadline = System.nanoTime() + WAIT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() - deadline >= 0) {
                fail("condition not met within " + WAIT);
            }
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                fail("interrupted");
            }
        }
    }

    private static Optional<JWKSet> fetch(DefaultJwkSetFetcher fetcher) {
        return Mono.from(fetcher.fetch(PROVIDER, URL)).blockOptional(WAIT);
    }

    private static DefaultJwkSetFetcher fetcher(JwksClient client, JwksClientConfiguration configuration) {
        return new DefaultJwkSetFetcher(client, configuration, retryOperationsFactory);
    }

    private static DefaultJwkSetFetcher fetcher(JwksClient client, JwksClientConfiguration configuration, FakeClock clock) {
        return new DefaultJwkSetFetcher(client, configuration, () -> retryOperationsFactory, clock::nanoTime);
    }

    private static JwksClientConfigurationProperties configuration(int attempts, Duration delay) {
        JwksClientConfigurationProperties.RetryConfigurationProperties retry = new JwksClientConfigurationProperties.RetryConfigurationProperties();
        retry.setAttempts(attempts);
        retry.setDelay(delay);
        JwksClientConfigurationProperties configuration = new JwksClientConfigurationProperties();
        configuration.setFailureBackoff(Duration.ofSeconds(10));
        configuration.setRetry(retry);
        return configuration;
    }

    private static final class FakeClock {
        private final AtomicLong nanos = new AtomicLong();

        long nanoTime() {
            return nanos.get();
        }

        void advance(Duration duration) {
            nanos.addAndGet(duration.toNanos());
        }
    }

    /**
     * Answers the n-th invocation (starting at 1) with the given function.
     */
    private static final class CountingJwksClient implements JwksClient {
        private final AtomicInteger invocations = new AtomicInteger();
        private final Function<Integer, Publisher<String>> response;

        private CountingJwksClient(Function<Integer, Publisher<String>> response) {
            this.response = response;
        }

        @Override
        public Publisher<String> load(String providerName, String url) {
            return response.apply(invocations.incrementAndGet());
        }
    }
}
