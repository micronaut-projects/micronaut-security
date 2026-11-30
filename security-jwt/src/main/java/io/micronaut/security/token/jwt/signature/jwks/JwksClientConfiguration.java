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

import org.jspecify.annotations.NonNull;

import java.time.Duration;

/**
 * Configuration for the retrieval of remote JSON Web Key Sets.
 *
 * @author Sergio del Amo
 * @since 5.5.2
 */
public interface JwksClientConfiguration {

    /**
     * How long a remote JWK Set is not requested again after a retrieval failed or returned no keys.
     * A zero or negative duration disables the back-off.
     *
     * @return The failure back-off duration.
     */
    @NonNull
    Duration getFailureBackoff();

    /**
     * How long a remote JWK Set retrieval may take before it is given up and treated as a failure.
     * It bounds the retrieval shared by concurrent callers even when the underlying {@link JwksClient} has no timeout of its own.
     * It covers the whole retrieval, including its {@link #getRetryAttempts() retries} and the delays between them.
     * A zero or negative duration disables the timeout.
     *
     * @return The retrieval timeout.
     */
    @NonNull
    Duration getRetrievalTimeout();

    /**
     * How many times a failed remote JWK Set retrieval is retried with Micronaut Retry, after the first request, before the failure is recorded and the failure back-off starts.
     * An error signal or an empty result from the {@link JwksClient} is retried, so is a timeout of the client itself.
     * An unparseable response, a JWK Set without keys and the {@link #getRetrievalTimeout() retrieval timeout} are not retried.
     * Zero or a negative value disables the retry.
     * <p>
     * The default implementation returns {@code 0}, so implementations written before the retry existed keep their behaviour.
     * </p>
     *
     * @return The number of retries after the first request.
     * @since 5.6.0
     */
    default int getRetryAttempts() {
        return 0;
    }

    /**
     * Fixed delay between a failed remote JWK Set retrieval attempt and the next one. A zero or negative duration retries immediately.
     * A retry invokes the {@link JwksClient} on a Reactor scheduler thread, so a client must not block the calling thread.
     * <p>
     * The default implementation returns {@link Duration#ZERO}.
     * </p>
     *
     * @return The delay between retries.
     * @since 5.6.0
     */
    @NonNull
    default Duration getRetryDelay() {
        return Duration.ZERO;
    }
}
