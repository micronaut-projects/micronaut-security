/*
 * Copyright 2017-2023 original authors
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
package io.micronaut.security.token.jwt.signature.jwks;

import com.nimbusds.jose.jwk.JWKSet;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.context.BeanProvider;
import io.micronaut.core.optim.StaticOptimizations;
import io.micronaut.retry.RetryOperations;
import io.micronaut.retry.RetryOperationsFactory;
import io.micronaut.retry.RetryPolicy;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.text.ParseException;
import java.time.Duration;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Default implementation of {@link JwkSetFetcher} for {@link JWKSet}.
 * @author Sergio del Amo
 * @since 3.9.0
 */
@Singleton
public class DefaultJwkSetFetcher implements JwkSetFetcher<JWKSet> {
    public static final Optimizations OPTIMIZATIONS = StaticOptimizations.get(Optimizations.class).orElse(new Optimizations(Collections.emptyMap()));

    private static final Logger LOG = LoggerFactory.getLogger(DefaultJwkSetFetcher.class);

    /**
     * Longest back-off representable in nanoseconds without risking overflow of the monotonic clock arithmetic.
     */
    private static final long MAX_BACKOFF_NANOS = Long.MAX_VALUE / 2;

    /**
     * Most retries after the first request. Micronaut Retry nests one subscriber chain per retry, and the final signal travels
     * through all of them on one thread stack: a few hundred to a few thousand retries overflow it, and the shared retrieval then
     * never terminates. Ten retries stay far below that, even on small thread stacks.
     */
    private static final int MAX_RETRY_ATTEMPTS = 10;

    /**
     * Durations from this many seconds on are logged in whole seconds, since their milliseconds may not fit in a long.
     */
    private static final long MAX_FORMATTED_SECONDS = Long.MAX_VALUE / 1000;

    private static final Pattern CONTROL_CHARACTERS = Pattern.compile("\\p{Cntrl}");

    /**
     * Signals an empty result of the {@link JwksClient} to Micronaut Retry, which only retries errors. The stock clients log
     * their failures and complete empty, so an empty result is a failed request.
     */
    private static final NoResponseException NO_RESPONSE = new NoResponseException();

    /**
     * Signals that the retrieval timeout fired, to tell it apart from a timeout of the {@link JwksClient} itself.
     */
    private static final RetrievalTimeoutException RETRIEVAL_TIMEOUT = new RetrievalTimeoutException();

    private final JwksClient jwksClient;
    private final Duration failureBackoff;
    private final long failureBackoffNanos;
    @Nullable
    private final Duration retrievalTimeout;
    private final LongSupplier nanoTime;
    @Nullable
    private final RetryOperations retryOperations;
    private final int retryAttempts;
    @NonNull
    private final Duration retryDelay;
    /**
     * Provider name and JWKS url to the monotonic time (see {@link System#nanoTime()}) at which the JWK Set may be requested again.
     * Keyed like {@link #inFlight}, since the provider selects the {@link JwksClient} settings and two providers sharing a url may fail independently.
     */
    private final Map<FetchKey, Long> failures = new ConcurrentHashMap<>();
    private final Map<FetchKey, Mono<JWKSet>> inFlight = new ConcurrentHashMap<>();

    /**
     * @param jwksClient JWKS Client
     * @deprecated Use {@link #DefaultJwkSetFetcher(JwksClient, JwksClientConfiguration)} instead.
     */
    @Deprecated(forRemoval = true, since = "5.5.2")
    public DefaultJwkSetFetcher(JwksClient jwksClient) {
        this(jwksClient, new JwksClientConfigurationProperties());
    }

    /**
     * A failed retrieval is not retried, whatever {@link JwksClientConfiguration#getRetryAttempts()} says: the retry needs Micronaut
     * Retry, which only the constructor used for dependency injection receives. A subclass calling this constructor does not retry.
     * @param jwksClient JWKS Client
     * @param jwksClientConfiguration JWKS Client Configuration
     * @since 5.5.2
     */
    public DefaultJwkSetFetcher(JwksClient jwksClient, JwksClientConfiguration jwksClientConfiguration) {
        this(jwksClient, jwksClientConfiguration, null, System::nanoTime);
    }

    /**
     * @param jwksClient JWKS Client
     * @param jwksClientConfiguration JWKS Client Configuration
     * @param retryOperationsFactory Micronaut Retry factory used to retry a failed retrieval as configured by {@link JwksClientConfiguration#getRetryAttempts()} and {@link JwksClientConfiguration#getRetryDelay()}.
     * It is resolved only when retries are enabled, so that {@code retry.attempts: 0} does not need a working Micronaut Retry.
     */
    @Inject
    DefaultJwkSetFetcher(JwksClient jwksClient, JwksClientConfiguration jwksClientConfiguration, BeanProvider<RetryOperationsFactory> retryOperationsFactory) {
        this(jwksClient, jwksClientConfiguration, retryOperationsFactory::get, System::nanoTime);
    }

    /**
     * Constructor with an explicit Micronaut Retry factory, for tests.
     * @param jwksClient JWKS Client
     * @param jwksClientConfiguration JWKS Client Configuration
     * @param retryOperationsFactory Micronaut Retry factory
     */
    DefaultJwkSetFetcher(JwksClient jwksClient, JwksClientConfiguration jwksClientConfiguration, RetryOperationsFactory retryOperationsFactory) {
        this(jwksClient, jwksClientConfiguration, () -> retryOperationsFactory, System::nanoTime);
    }

    /**
     * Constructor with an explicit monotonic clock and no retry, for tests.
     * @param jwksClient JWKS Client
     * @param jwksClientConfiguration JWKS Client Configuration
     * @param nanoTime Monotonic clock in nanoseconds, see {@link System#nanoTime()}
     */
    DefaultJwkSetFetcher(JwksClient jwksClient, JwksClientConfiguration jwksClientConfiguration, LongSupplier nanoTime) {
        this(jwksClient, jwksClientConfiguration, null, nanoTime);
    }

    /**
     * Constructor with an explicit monotonic clock, for tests.
     * @param jwksClient JWKS Client
     * @param jwksClientConfiguration JWKS Client Configuration
     * @param retryOperationsFactory Supplies the Micronaut Retry factory, called only when retries are enabled, or null not to retry a failed retrieval
     * @param nanoTime Monotonic clock in nanoseconds, see {@link System#nanoTime()}
     */
    DefaultJwkSetFetcher(JwksClient jwksClient,
                         JwksClientConfiguration jwksClientConfiguration,
                         @Nullable Supplier<RetryOperationsFactory> retryOperationsFactory,
                         LongSupplier nanoTime) {
        this.jwksClient = jwksClient;
        this.failureBackoff = jwksClientConfiguration.getFailureBackoff();
        this.failureBackoffNanos = toNanosSaturated(failureBackoff);
        Duration timeout = jwksClientConfiguration.getRetrievalTimeout();
        this.retrievalTimeout = timeout.isZero() || timeout.isNegative() ? null : timeout;
        this.nanoTime = nanoTime;
        int attempts = jwksClientConfiguration.getRetryAttempts();
        if (attempts > MAX_RETRY_ATTEMPTS) {
            if (LOG.isWarnEnabled()) {
                LOG.warn("{} retries of a failed JWK Set retrieval are configured ({}.attempts): retrying at most {} times",
                    attempts, JwksClientConfigurationProperties.RetryConfigurationProperties.PREFIX, MAX_RETRY_ATTEMPTS);
            }
            attempts = MAX_RETRY_ATTEMPTS;
        }
        Duration delay = jwksClientConfiguration.getRetryDelay();
        this.retryDelay = delay.isNegative() ? Duration.ZERO : delay;
        if (retryOperationsFactory == null || attempts <= 0) {
            if (retryOperationsFactory == null && attempts > 0 && LOG.isDebugEnabled()) {
                LOG.debug("{} does not retry a failed JWK Set retrieval although {} retries are configured: it was created without Micronaut Retry", getClass().getName(), attempts);
            }
            this.retryAttempts = 0;
            this.retryOperations = null;
        } else {
            this.retryAttempts = attempts;
            this.retryOperations = retryOperationsFactory.get().createRetryOperations(retryPolicy(attempts, retryDelay));
            warnIfRetriesAreNotBounded();
        }
    }

    /**
     * Requests waiting on the verification wait for the whole retried retrieval: warn when its configuration lets them wait longer
     * than intended.
     */
    private void warnIfRetriesAreNotBounded() {
        if (!LOG.isWarnEnabled()) {
            return;
        }
        if (retrievalTimeout == null) {
            LOG.warn("JWK Set retrieval retries are enabled without a retrieval timeout ({}.retrieval-timeout): requests waiting on the verification are held for all {} attempts and their delays of {} each",
                JwksClientConfigurationProperties.PREFIX, retryAttempts + 1, format(retryDelay));
        } else if (retryDelay.compareTo(retrievalTimeout.dividedBy(retryAttempts)) >= 0) {
            // compared by division: the delay may be too large to multiply
            LOG.warn("The delays of the JWK Set retrieval retries ({} x {}) reach the retrieval timeout ({}): the last retries never run and a failing endpoint holds requests for the whole timeout",
                retryAttempts, format(retryDelay), format(retrievalTimeout));
        }
    }

    @Override
    @NonNull
    @SingleResult
    public Publisher<JWKSet> fetch(@Nullable String providerName, @Nullable String url) {
        if (url == null) {
            return Mono.empty();
        }
        Optional<Publisher<JWKSet>> optionalJWKSetPublisher = OPTIMIZATIONS.findJwkSet(url)
                .map(Supplier::get)
                .map(Mono::just);
        return optionalJWKSetPublisher.orElseGet(() -> load(providerName, url));
    }

    /**
     * Clears the cache for the given url, including the failure back-off of every provider using it, so that the JWK Set is requested again on the next fetch.
     * @param url The Jwks uri
     */
    @Override
    public void clearCache(@NonNull String url) {
        OPTIMIZATIONS.clear(url);
        failures.keySet().removeIf(key -> url.equals(key.url()));
    }

    /**
     * Loads the JWK Set unless a previous retrieval for the provider and url failed less than the configured back-off ago.
     * <p>
     * Concurrent callers for the same provider and url share one retrieval. The shared retrieval is deliberately not cancelled when
     * the callers cancel (for example because another signature configuration verified the token first): it runs to completion, retries
     * included, and a failure is recorded whether or not a caller is still listening. Otherwise a caller able to cancel the
     * verification could trigger one outbound request to a failing JWKS endpoint per request, which is what the back-off prevents.
     * Callers arriving during an attempt or a retry delay join the shared retrieval.
     * </p>
     * @param providerName The provider name
     * @param url The Jwks uri
     * @return The JWK Set, or empty if it cannot be retrieved, cannot be parsed, contains no keys or the url is backing off.
     */
    @NonNull
    @SingleResult
    private Publisher<JWKSet> load(@Nullable String providerName, @NonNull String url) {
        return Mono.defer(() -> {
            FetchKey key = new FetchKey(providerName, url);
            if (isBackingOff(key)) {
                if (LOG.isDebugEnabled()) {
                    LOG.debug("Skipping JWK Set retrieval from {} for provider {}: a previous retrieval failed less than {} ago", url, providerName, failureBackoff);
                }
                return Mono.empty();
            }
            return inFlight.computeIfAbsent(key, k -> retrieve(k)
                    .doFinally(signal -> inFlight.remove(k))
                    .cache());
        });
    }

    /**
     * Retrieves the JWK Set and records the outcome for the back-off: a success clears it, a failure of any kind starts it.
     * <p>
     * A request which fails (an error signal, including a {@link JwksClient} which throws instead of returning a publisher, or an
     * empty result) is retried with Micronaut Retry as configured, before the failure is recorded. An unparseable response or a JWK
     * Set without keys is not retried. The retrieval timeout bounds the whole retrieval, retries included, and is not retried.
     * </p>
     * @param key The provider name and Jwks uri
     * @return The JWK Set, or empty if the retrieval fails (including a {@link JwksClient} which throws instead of returning a publisher or does not complete within the retrieval timeout), the response cannot be parsed or the JWK Set contains no keys.
     */
    @NonNull
    private Mono<JWKSet> retrieve(@NonNull FetchKey key) {
        String url = key.url();
        // defer so that an exception thrown by the client itself is handled, and recorded, like an error signal
        Mono<String> content = Mono.defer(() -> Mono.from(jwksClient.load(key.providerName(), url)));
        if (retryOperations != null) {
            content = retried(content, key);
        }
        if (retrievalTimeout != null) {
            // the retrieval is shared by every caller for this provider and url: a client which never completes must not block them forever
            content = content.timeout(retrievalTimeout, Mono.error(RETRIEVAL_TIMEOUT));
        }
        return content
            .mapNotNull(jwkSetContent -> parse(jwkSetContent, url))
            .filter(jwkSet -> {
                if (jwkSet.isEmpty()) {
                    if (LOG.isWarnEnabled()) {
                        LOG.warn("JWK Set retrieved from {} contains no keys", url);
                    }
                    return false;
                }
                return true;
            })
            .onErrorResume(e -> {
                // The fetcher contract is "empty on failure"
                if (LOG.isWarnEnabled()) {
                    if (e == RETRIEVAL_TIMEOUT) {
                        LOG.warn("JWK Set retrieval from {} did not complete within {}{} ({}.retrieval-timeout); {}",
                            source(key), format(retrievalTimeout), retryOperations == null ? "" : ", retries included", JwksClientConfigurationProperties.PREFIX, backoffNotice());
                    } else {
                        LOG.warn("Failed to retrieve JWK Set from {}: {}", url, describe(e));
                    }
                }
                return Mono.empty();
            })
            .doOnNext(jwkSet -> failures.remove(key))
            .switchIfEmpty(Mono.fromRunnable(() -> recordFailure(key)));
    }

    /**
     * Retries a failed request with Micronaut Retry. Only the request is retried: parsing happens afterwards, so an unparseable response is not retried.
     * @param request The request to the {@link JwksClient}
     * @param key The provider name and Jwks uri
     * @return The response, or empty once the retries are exhausted, which is logged
     */
    @NonNull
    private Mono<String> retried(@NonNull Mono<String> request, @NonNull FetchKey key) {
        return Mono.defer(() -> {
            AtomicInteger attempts = new AtomicInteger();
            AtomicReference<AttemptError> lastError = new AtomicReference<>();
            return Mono.from(retryOperations.executePublisher(() -> {
                    int attempt = attempts.incrementAndGet();
                    return request
                        .switchIfEmpty(Mono.error(NO_RESPONSE))
                        .doOnError(e -> onAttemptFailed(key, attempt, e, lastError));
                }))
                .doOnNext(content -> {
                    int attempt = attempts.get();
                    if (attempt > 1 && LOG.isDebugEnabled()) {
                        LOG.debug("JWK Set retrieved from {} on attempt {} of {}: the earlier failures did not reject any token", source(key), attempt, retryAttempts + 1);
                    }
                })
                .onErrorResume(e -> {
                    onRetriesExhausted(key, attempts.get(), e, lastError.get());
                    return Mono.empty();
                });
        });
    }

    private void onAttemptFailed(@NonNull FetchKey key, int attempt, @NonNull Throwable e, @NonNull AtomicReference<AttemptError> lastError) {
        if (e != NO_RESPONSE) {
            lastError.set(new AttemptError(attempt, e));
        }
        // the last attempt is reported once the retries are exhausted
        if (attempt <= retryAttempts && e instanceof Exception && LOG.isDebugEnabled()) {
            LOG.debug("JWK Set request {} of {} to {} failed, retrying in {}: {}", attempt, retryAttempts + 1, source(key), format(retryDelay), describe(e));
        }
    }

    private void onRetriesExhausted(@NonNull FetchKey key, int attempts, @NonNull Throwable e, @Nullable AttemptError lastError) {
        if (!LOG.isWarnEnabled()) {
            return;
        }
        // the error of an earlier attempt, when the last one completed empty: the client logged why it has no response, not this error
        String earlierError = e == NO_RESPONSE && lastError != null
            ? ", last error (attempt " + lastError.attempt() + "): " + describe(lastError.error())
            : "";
        LOG.warn("JWK Set retrieval from {} failed after {} {}, last attempt: {}{}; {}",
            source(key), attempts, attempts == 1 ? "attempt" : "attempts", describe(e), earlierError, backoffNotice());
    }

    @NonNull
    private String backoffNotice() {
        return failureBackoffNanos > 0
            ? "tokens which need this JWK Set are rejected for " + format(failureBackoff) + " (" + JwksClientConfigurationProperties.PREFIX + ".failure-backoff)"
            : "the failure back-off is disabled";
    }

    /**
     * @param e The failure
     * @return The failure for a log line, with control characters (line breaks included) replaced, since a custom
     * {@link JwksClient} may put response content into its exception messages (CWE-117)
     */
    @NonNull
    private static String describe(@NonNull Throwable e) {
        return e == NO_RESPONSE ? "no response, see the JWKS client log" : CONTROL_CHARACTERS.matcher(e.toString()).replaceAll("_");
    }

    @NonNull
    private static String source(@NonNull FetchKey key) {
        return key.providerName() == null ? key.url() : key.url() + " for provider " + key.providerName();
    }

    @NonNull
    private static String format(@NonNull Duration duration) {
        if (duration.getSeconds() >= MAX_FORMATTED_SECONDS) {
            return duration.getSeconds() + "s";
        }
        long millis = duration.toMillis();
        return millis % 1000 == 0 ? millis / 1000 + "s" : millis + "ms";
    }

    @NonNull
    private static RetryPolicy retryPolicy(int attempts, @NonNull Duration delay) {
        return RetryPolicy.builder()
            .maxAttempts(attempts) // Micronaut Retry counts retries after the first invocation
            .delay(delay)
            .multiplier(1) // fixed delay
            .jitter(0)
            .capturedException(Exception.class) // any error signal of the client, checked exceptions such as TimeoutException included
            .build();
    }

    @Nullable
    private static JWKSet parse(@NonNull String jwkSetContent, @NonNull String url) {
        try {
            return JWKSet.parse(jwkSetContent);
        } catch (ParseException e) {
            if (LOG.isErrorEnabled()) {
                LOG.error("Exception parsing JWK Set response from " + url, e);
            }
        }
        return null;
    }

    private boolean isBackingOff(@NonNull FetchKey key) {
        Long retryAt = failures.get(key);
        return retryAt != null && nanoTime.getAsLong() - retryAt < 0;
    }

    private void recordFailure(@NonNull FetchKey key) {
        if (failureBackoffNanos <= 0) {
            return;
        }
        failures.put(key, nanoTime.getAsLong() + failureBackoffNanos);
    }

    private static long toNanosSaturated(@NonNull Duration duration) {
        if (duration.isNegative() || duration.isZero()) {
            return 0;
        }
        if (duration.getSeconds() >= TimeUnit.NANOSECONDS.toSeconds(MAX_BACKOFF_NANOS)) {
            return MAX_BACKOFF_NANOS;
        }
        return duration.toNanos();
    }

    /**
     * Identity of a retrieval: the provider selects the {@link JwksClient} settings, so the same url may behave differently per provider.
     * @param providerName The provider name
     * @param url The Jwks uri
     */
    private record FetchKey(@Nullable String providerName, @NonNull String url) {
    }

    /**
     * An empty result of the {@link JwksClient}, as an error for Micronaut Retry. Stackless, since it is a shared constant.
     */
    private static final class NoResponseException extends RuntimeException {
        private NoResponseException() {
            super("No JWK Set response", null, false, false);
        }
    }

    /**
     * The error signalled by a failed attempt.
     * @param attempt The attempt, starting at 1
     * @param error The error
     */
    private record AttemptError(int attempt, @NonNull Throwable error) {
    }

    /**
     * The retrieval timeout fired. Stackless, since it is a shared constant.
     */
    private static final class RetrievalTimeoutException extends RuntimeException {
        private RetrievalTimeoutException() {
            super("JWK Set retrieval timed out", null, false, false);
        }
    }

    /**
     * AOT Optimizations.
     */
    public static class Optimizations {
        private final Map<String, Supplier<JWKSet>> suppliers;

        /**
         *
         * @param suppliers Map with key being the Jwks uri and value the Json Web Key Set.
         */
        public Optimizations(@NonNull Map<String, Supplier<JWKSet>> suppliers) {
            this.suppliers = suppliers;
        }

        /**
         *
         * @param url Json Web Key Set Url
         * @return a Json Web Key  supplier or an empty optional if not cached
         */
        public Optional<Supplier<JWKSet>> findJwkSet(@NonNull String url) {
            return Optional.ofNullable(suppliers.get(url));
        }

        /**
         * @param url Json Web Key Set Url
         */
        public void clear(@NonNull String url) {
            suppliers.remove(url);
        }
    }
}
