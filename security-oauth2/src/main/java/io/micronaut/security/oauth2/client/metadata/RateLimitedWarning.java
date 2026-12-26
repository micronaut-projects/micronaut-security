/*
 * Copyright 2017-2026 original authors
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
package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.core.annotation.Internal;
import org.slf4j.Logger;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A warning which unauthenticated users cause, so it is logged at most once per minute.
 *
 * @since 5.6.0
 */
@Internal
final class RateLimitedWarning {

    private static final long INTERVAL_NANOS = TimeUnit.MINUTES.toNanos(1);

    private final AtomicLong next = new AtomicLong(System.nanoTime());
    private final Logger logger;
    private final String message;

    /**
     * @param logger The logger
     * @param message The message
     */
    RateLimitedWarning(Logger logger, String message) {
        this.logger = logger;
        this.message = message;
    }

    /**
     * Logs the warning, unless it was logged less than a minute ago.
     */
    void log() {
        log(System.nanoTime());
    }

    /**
     * @param now The current time, in nanoseconds
     */
    void log(long now) {
        long due = next.get();
        if (now - due >= 0 && next.compareAndSet(due, now + INTERVAL_NANOS)) {
            logger.warn(message);
        }
    }
}
