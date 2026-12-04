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
package io.micronaut.security.csp.report;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Filter;
import io.micronaut.http.annotation.RequestFilter;
import io.micronaut.http.annotation.ServerFilter;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.filter.HttpServerFilter;
import io.micronaut.http.filter.ServerFilterChain;
import io.micronaut.http.server.annotation.PreMatching;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;

import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A filter that continues with a mutable view of the request, which on the Netty server is neither
 * the server request nor a request wrapper, must not hide the body from the report controller, and
 * a body that a filter sets on the view is the batch that reaches the handler.
 */
@Property(name = "spec.name", value = ContentSecurityPolicyControllerMutatedRequestTest.SPEC_NAME)
@Property(name = "micronaut.security.csp.report-to.enabled", value = "true")
@Property(name = "micronaut.server.max-request-size", value = "16MB")
@MicronautTest
class ContentSecurityPolicyControllerMutatedRequestTest {
    static final String SPEC_NAME = "ContentSecurityPolicyControllerMutatedRequestTest";
    static final String MUTATE_HEADER = "X-Mutate";
    static final String MUTATED_HEADER = "X-Mutated";
    static final String REPLACE_HEADER = "X-Replace-Body";

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Inject
    EmbeddedServer server;

    @Inject
    BatchListener listener;

    @BeforeEach
    void resetTheListener() {
        listener.hashes.clear();
        listener.mutatedHeader = null;
    }

    @Test
    void deliversTheBatchBehindAHeaderOnlyMutationByACatchAllPreMatchingFilter() {
        HttpResponse<?> response = httpClient.toBlocking().exchange(delivery("sha256-a").header(MUTATE_HEADER, "true"));

        assertEquals(HttpStatus.NO_CONTENT, response.getStatus());
        assertEquals(List.of("sha256-a"), listener.hashes);
        assertEquals("true", listener.mutatedHeader, "the controller received the mutated request");
    }

    @Test
    void deliversTheBatchThatAFilterSetAsTheBodyOfTheRequest() {
        HttpResponse<?> response = httpClient.toBlocking().exchange(delivery("sha256-a").header(REPLACE_HEADER, "sha256-b"));

        assertEquals(HttpStatus.NO_CONTENT, response.getStatus());
        assertEquals(List.of("sha256-b"), listener.hashes);
    }

    @Test
    void deliversTheBatchThatAFilterSetBehindAHeaderOnlyMutation() {
        HttpResponse<?> response = httpClient.toBlocking().exchange(delivery("sha256-a")
            .header(MUTATE_HEADER, "true")
            .header(REPLACE_HEADER, "sha256-b"));

        assertEquals(HttpStatus.NO_CONTENT, response.getStatus());
        assertEquals(List.of("sha256-b"), listener.hashes);
        assertEquals("true", listener.mutatedHeader);
    }

    @Test
    void rejectsAChunkedBodyOverTheLimitBehindAHeaderOnlyMutation() throws IOException {
        try (Socket socket = ReportDeliverySockets.connect(server)) {
            ReportDeliverySockets.sendUnterminatedChunkOverTheLimit(server, socket, MUTATE_HEADER + ": true");

            assertEquals("HTTP/1.1 400 Bad Request", ReportDeliverySockets.finalStatusLine(socket));
        }
        assertEquals(List.of(), listener.hashes);
    }

    static String batch(String hash) {
        return """
            [{"type": "csp-hash", "age": 1, "url": "https://example.com/", "user_agent": "Example Browser", "body": {"hash": "%s"}}]"""
            .formatted(hash);
    }

    private static MutableHttpRequest<byte[]> delivery(String hash) {
        return HttpRequest.POST(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH, batch(hash).getBytes(StandardCharsets.UTF_8))
            .contentType(MediaType.of(ContentSecurityPolicyController.APPLICATION_REPORTS_JSON));
    }

    /**
     * Matches every request, runs before route matching and is ordered first. Its header-only
     * mutation leaves the body on the Netty server reachable only through the server's own body
     * binding.
     */
    @Requires(property = "spec.name", value = SPEC_NAME)
    @ServerFilter(ServerFilter.MATCH_ALL_PATTERN)
    static class CatchAllPreMatchingHeaderFilter implements Ordered {
        @PreMatching
        @RequestFilter
        HttpRequest<?> addHeader(HttpRequest<?> request) {
            return request.getHeaders().contains(MUTATE_HEADER) ? request.mutate().header(MUTATED_HEADER, "true") : request;
        }

        @Override
        public int getOrder() {
            return Ordered.HIGHEST_PRECEDENCE;
        }
    }

    /**
     * Replaces the body of the request with a batch that has the hash the client names.
     */
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Filter(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH)
    static class BodyReplacingFilter implements HttpServerFilter {
        @Override
        public Publisher<MutableHttpResponse<?>> doFilter(HttpRequest<?> request, ServerFilterChain chain) {
            String hash = request.getHeaders().get(REPLACE_HEADER);
            if (hash == null) {
                return chain.proceed(request);
            }
            return chain.proceed(request.mutate().body(batch(hash).getBytes(StandardCharsets.UTF_8)));
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class BatchListener implements ContentSecurityPolicyReportHandler {
        private final List<String> hashes = new CopyOnWriteArrayList<>();
        private volatile String mutatedHeader;

        @Override
        public void handle(List<ContentSecurityPolicyReport> reports, HttpRequest<?> request) {
            for (ContentSecurityPolicyReport report : reports) {
                hashes.add(((ContentSecurityPolicyHashReportBody) report.body()).hash());
            }
            mutatedHeader = request.getHeaders().get(MUTATED_HEADER);
        }
    }
}
