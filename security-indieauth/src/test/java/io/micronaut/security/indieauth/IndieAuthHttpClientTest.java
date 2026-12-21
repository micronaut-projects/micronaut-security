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
package io.micronaut.security.indieauth;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.client.HttpClient;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The Netty client keeps an entry for every host it connected to, so the IndieAuth client is replaced after a number
 * of distinct hosts, and the old one is closed once its requests complete.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IndieAuthHttpClientTest {

    private IndieWeb web;
    private ApplicationContext context;
    private final CountDownLatch slowArrived = new CountDownLatch(1);
    private final CompletableFuture<Void> releaseSlow = new CompletableFuture<>();

    @BeforeAll
    void start() {
        web = new IndieWeb();
        web.html("/page", "<html></html>");
        // the response is held until the test releases it
        web.route("GET", "/slow", (request, form) -> {
            slowArrived.countDown();
            return Mono.fromFuture(releaseSlow).thenReturn(HttpResponse.ok("late"));
        });
        context = ApplicationContext.run(Map.of("micronaut.security.indieauth.allow-private-addresses", true));
    }

    @AfterAll
    void stop() {
        context.close();
        web.close();
    }

    private IndieAuthHttpClient client(int maxHostsPerClient) {
        IndieAuthConfigurationProperties configuration = new IndieAuthConfigurationProperties();
        return new IndieAuthHttpClient(context, configuration, url -> true, maxHostsPerClient);
    }

    private String url(String host, String path) {
        return web.url(path).replace("localhost", host);
    }

    @Test
    void clientIsReplacedAfterTheHostLimit() {
        try (IndieAuthHttpClient indieAuthHttpClient = client(1)) {
            HttpClient first = indieAuthHttpClient.currentClient();
            indieAuthHttpClient.get(URI.create(url("localhost", "/page")), "text/html").block();
            indieAuthHttpClient.get(URI.create(url("localhost", "/page")), "text/html").block();
            assertSame(first, indieAuthHttpClient.currentClient(), "the same host does not count twice");

            indieAuthHttpClient.get(URI.create(url("127.0.0.1", "/page")), "text/html").block();
            HttpClient second = indieAuthHttpClient.currentClient();
            assertNotSame(first, second);
            // the replaced client is closed once the previous request has released it, which can happen after block()
            Awaitility.await().atMost(Duration.ofSeconds(5)).until(() -> !first.isRunning());
            assertTrue(second.isRunning());
        }
    }

    @Test
    void replacedClientIsClosedAfterItsRequestsComplete() throws InterruptedException {
        try (IndieAuthHttpClient indieAuthHttpClient = client(1)) {
            HttpClient first = indieAuthHttpClient.currentClient();
            Mono<IndieAuthHttpClient.Resource> slow = indieAuthHttpClient.get(URI.create(url("localhost", "/slow")), "text/html").cache();
            slow.subscribe();
            assertTrue(slowArrived.await(5, TimeUnit.SECONDS), "the slow request reached the server");
            indieAuthHttpClient.get(URI.create(url("127.0.0.1", "/page")), "text/html").block();
            assertNotSame(first, indieAuthHttpClient.currentClient());
            assertTrue(first.isRunning(), "the replaced client still serves its request");
            releaseSlow.complete(null);
            assertEquals("late", new String(slow.block(Duration.ofSeconds(5)).body()));
            Awaitility.await().atMost(Duration.ofSeconds(5)).until(() -> !first.isRunning());
        }
    }

    @Test
    void requestsBeyondTheConcurrencyLimitFailAtOnce() {
        try (IndieAuthHttpClient indieAuthHttpClient = client(IndieAuthHttpClient.MAX_HOSTS_PER_CLIENT)) {
            int permits = indieAuthHttpClient.requestPermits.drainPermits();
            assertEquals(IndieAuthHttpClient.MAX_CONCURRENT_REQUESTS, permits);
            IndieAuthException e = org.junit.jupiter.api.Assertions.assertThrows(IndieAuthException.class,
                () -> indieAuthHttpClient.get(URI.create(url("localhost", "/page")), "text/html").block());
            assertEquals("Too many IndieAuth requests are in flight", e.getMessage());
            indieAuthHttpClient.requestPermits.release(permits);
            indieAuthHttpClient.get(URI.create(url("localhost", "/page")), "text/html").block();
            // the permit is returned once the request completes, which can happen after block() returns
            Awaitility.await().atMost(Duration.ofSeconds(5))
                .until(() -> indieAuthHttpClient.requestPermits.availablePermits() == IndieAuthHttpClient.MAX_CONCURRENT_REQUESTS);
        }
    }

    @Test
    void closeClosesTheCurrentClient() {
        IndieAuthHttpClient indieAuthHttpClient = client(IndieAuthHttpClient.MAX_HOSTS_PER_CLIENT);
        HttpClient client = indieAuthHttpClient.currentClient();
        indieAuthHttpClient.close();
        assertFalse(client.isRunning());
    }
}
