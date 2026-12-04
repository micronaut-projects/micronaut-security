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

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.core.util.ArgumentUtils;
import io.micronaut.security.token.jwt.config.JwtConfigurationProperties;
import org.jspecify.annotations.NonNull;

import java.time.Duration;

/**
 * {@link ConfigurationProperties} implementation of {@link JwksClientConfiguration}.
 *
 * @author Sergio del Amo
 * @since 5.5.2
 */
@ConfigurationProperties(JwksClientConfigurationProperties.PREFIX)
public class JwksClientConfigurationProperties implements JwksClientConfiguration {

    public static final String PREFIX = JwtConfigurationProperties.PREFIX + ".signatures.jwks-client";

    /**
     * The default failure back-off: 10 seconds.
     */
    @SuppressWarnings("WeakerAccess")
    public static final Duration DEFAULT_FAILURE_BACKOFF = Duration.ofSeconds(10);

    /**
     * The default retrieval timeout: 30 seconds.
     */
    @SuppressWarnings("WeakerAccess")
    public static final Duration DEFAULT_RETRIEVAL_TIMEOUT = Duration.ofSeconds(30);

    /**
     * The default number of retries after the first request of a failed JWK Set retrieval: 2.
     * @since 5.6.0
     */
    @SuppressWarnings("WeakerAccess")
    public static final int DEFAULT_RETRY_ATTEMPTS = 2;

    /**
     * The default delay between JWK Set retrieval attempts: 500 milliseconds.
     * @since 5.6.0
     */
    @SuppressWarnings("WeakerAccess")
    public static final Duration DEFAULT_RETRY_DELAY = Duration.ofMillis(500);

    @NonNull
    private Duration failureBackoff = DEFAULT_FAILURE_BACKOFF;

    @NonNull
    private Duration retrievalTimeout = DEFAULT_RETRIEVAL_TIMEOUT;

    @NonNull
    private RetryConfigurationProperties retry = new RetryConfigurationProperties();

    @Override
    @NonNull
    public Duration getFailureBackoff() {
        return failureBackoff;
    }

    @Override
    @NonNull
    public Duration getRetrievalTimeout() {
        return retrievalTimeout;
    }

    @Override
    public int getRetryAttempts() {
        return retry.getAttempts();
    }

    @Override
    @NonNull
    public Duration getRetryDelay() {
        return retry.getDelay();
    }

    /**
     * The retry of a failed remote JWK Set retrieval.
     *
     * @param retry The retry configuration.
     * @since 5.6.0
     */
    public void setRetry(@NonNull RetryConfigurationProperties retry) {
        ArgumentUtils.requireNonNull("retry", retry);
        this.retry = retry;
    }

    /**
     * How long a remote JWK Set retrieval may take before it is given up and treated as a failure, which starts the failure back-off.
     * Concurrent callers share one retrieval per signature configuration and url, so without this timeout a retrieval which never completes (for example a JWKS client without timeouts of its own) would block every token for that configuration.
     * It covers the whole retrieval, including its retries and the delays between them. Set it to 0 to disable the timeout. Default value (30 seconds).
     *
     * @param retrievalTimeout The retrieval timeout.
     */
    public void setRetrievalTimeout(@NonNull Duration retrievalTimeout) {
        ArgumentUtils.requireNonNull("retrievalTimeout", retrievalTimeout);
        this.retrievalTimeout = retrievalTimeout;
    }

    /**
     * How long a remote JWK Set is not requested again after a retrieval, retries included, failed (for example, connection refused, non-2xx response or unparseable body) or returned no keys.
     * While the back-off lasts, tokens which cannot be verified with another signature configuration are rejected without contacting the JWKS endpoint again.
     * Set it to 0 to disable the back-off. Default value (10 seconds).
     *
     * @param failureBackoff The failure back-off duration.
     */
    public void setFailureBackoff(@NonNull Duration failureBackoff) {
        ArgumentUtils.requireNonNull("failureBackoff", failureBackoff);
        this.failureBackoff = failureBackoff;
    }

    /**
     * Retry of a failed remote JWK Set retrieval, with Micronaut Retry.
     *
     * @since 5.6.0
     */
    @ConfigurationProperties("retry")
    public static class RetryConfigurationProperties {

        /**
         * The prefix of the retry properties.
         */
        public static final String PREFIX = JwksClientConfigurationProperties.PREFIX + ".retry";

        private int attempts = DEFAULT_RETRY_ATTEMPTS;

        @NonNull
        private Duration delay = DEFAULT_RETRY_DELAY;

        /**
         * @return The number of retries after the first request.
         */
        public int getAttempts() {
            return attempts;
        }

        /**
         * How many times a failed remote JWK Set retrieval (for example, connection refused, read timeout or non-2xx response) is retried after the first request, before the failure is recorded and the failure back-off starts.
         * An unparseable response or a JWK Set without keys is not retried. Concurrent requests share the retries.
         * Set it to 0 to disable the retry. Requests waiting on the verification wait for all the attempts, bounded by the retrieval timeout. At most 10: a larger value is treated as 10. Default value (2).
         *
         * @param attempts The number of retries after the first request.
         */
        public void setAttempts(int attempts) {
            this.attempts = attempts;
        }

        /**
         * @return The fixed delay between retrieval attempts.
         */
        @NonNull
        public Duration getDelay() {
            return delay;
        }

        /**
         * Fixed delay between a failed remote JWK Set retrieval attempt and the next one. Set it to 0 to retry immediately. The delays count towards the retrieval timeout: keep attempts times delay well below it. Default value (500 milliseconds).
         *
         * @param delay The fixed delay between retrieval attempts.
         */
        public void setDelay(@NonNull Duration delay) {
            ArgumentUtils.requireNonNull("delay", delay);
            this.delay = delay;
        }
    }
}
