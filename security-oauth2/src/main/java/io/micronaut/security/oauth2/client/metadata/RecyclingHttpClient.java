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
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.HttpClient;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;

/**
 * An HTTP client for hosts chosen by unauthenticated users. The Netty HTTP client keeps a connection pool for every host
 * it was asked to connect to, until it is closed. So this client replaces it after a number of distinct hosts, and closes
 * the old one once its requests complete. The number of requests in flight is limited, which also limits how many clients
 * wait to be closed.
 *
 * @since 5.6.0
 */
@Internal
final class RecyclingHttpClient implements AutoCloseable {

    /**
     * The number of distinct hosts after which the HTTP client is replaced.
     */
    static final int MAX_HOSTS = 64;

    /**
     * The maximum number of requests in flight.
     */
    static final int MAX_REQUESTS = 64;

    private static final Logger LOG = LoggerFactory.getLogger(RecyclingHttpClient.class);

    private final RateLimitedWarning tooManyRequests = new RateLimitedWarning(LOG, "Too many requests for client metadata documents are in flight");
    private final Supplier<HttpClient> factory;
    private final Semaphore permits = new Semaphore(MAX_REQUESTS);
    private Generation current;
    private boolean closed;

    /**
     * @param factory Creates HTTP clients
     */
    RecyclingHttpClient(Supplier<HttpClient> factory) {
        this.factory = factory;
        this.current = new Generation(factory.get());
    }

    /**
     * @param request The request, with an absolute URI
     * @return The response, or nothing if too many requests are in flight or the client is closed
     */
    Mono<HttpResponse<byte[]>> exchange(MutableHttpRequest<?> request) {
        return Mono.defer(() -> {
            if (!permits.tryAcquire()) {
                tooManyRequests.log();
                return Mono.empty();
            }
            Generation generation = null;
            try {
                generation = acquireGeneration(request.getUri());
            } finally {
                if (generation == null) {
                    permits.release();
                }
            }
            if (generation == null) {
                return Mono.empty();
            }
            Generation acquired = generation;
            return Mono.defer(() -> Mono.from(acquired.client.exchange(request, byte[].class)))
                .doFinally(signal -> {
                    release(acquired);
                    permits.release();
                });
        });
    }

    private synchronized @Nullable Generation acquireGeneration(URI uri) {
        if (closed) {
            return null;
        }
        // not normalized, as the key of the connection pool is not either
        String host = uri.getScheme() + "://" + uri.getRawAuthority();
        if (!current.hosts.contains(host) && current.hosts.size() == MAX_HOSTS) {
            Generation retired = current;
            current = new Generation(factory.get());
            closeIfUnused(retired);
        }
        current.hosts.add(host);
        current.requests++;
        return current;
    }

    private synchronized void release(Generation generation) {
        generation.requests--;
        if (generation != current || closed) {
            closeIfUnused(generation);
        }
    }

    private static void closeIfUnused(Generation generation) {
        if (generation.requests == 0) {
            generation.client.close();
        }
    }

    /**
     * Closes the current client. One in use by requests of a previous generation is closed when they complete.
     */
    @Override
    public synchronized void close() {
        closed = true;
        current.client.close();
    }

    private static final class Generation {
        private final HttpClient client;
        private final Set<String> hosts = new HashSet<>();
        private int requests;

        private Generation(HttpClient client) {
            this.client = client;
        }
    }
}
