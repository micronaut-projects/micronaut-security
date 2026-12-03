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
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Filter;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.filter.HttpServerFilter;
import io.micronaut.http.filter.ServerFilterChain;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A filter that continues with a mutable view of the request, which on the Netty server is neither
 * the server request nor a request wrapper, must not hide the body from the report controller.
 */
@Property(name = "spec.name", value = ContentSecurityPolicyControllerMutatedRequestTest.SPEC_NAME)
@Property(name = "micronaut.security.csp.report-to.enabled", value = "true")
@MicronautTest
class ContentSecurityPolicyControllerMutatedRequestTest {
    static final String SPEC_NAME = "ContentSecurityPolicyControllerMutatedRequestTest";
    static final String MUTATED_HEADER = "X-Mutated";
    private static final String CSP_HASH_BATCH = """
        [{"type": "csp-hash", "age": 1, "url": "https://example.com/", "user_agent": "Example Browser", "body": {"hash": "sha256-example"}}]""";

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Inject
    BatchListener listener;

    @Test
    void deliversTheBatchOfARequestThatAFilterMutated() {
        HttpResponse<?> response = httpClient.toBlocking().exchange(HttpRequest.POST(
                ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH, CSP_HASH_BATCH.getBytes(StandardCharsets.UTF_8))
            .contentType(MediaType.of(ContentSecurityPolicyController.APPLICATION_REPORTS_JSON)));

        assertEquals(HttpStatus.NO_CONTENT, response.getStatus());
        assertEquals(1, listener.batches.size());
        assertEquals("sha256-example", ((ContentSecurityPolicyHashReportBody) listener.batches.get(0).get(0).body()).hash());
        assertEquals("true", listener.mutatedHeader, "the controller received the mutated request");
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Filter(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH)
    static class HeaderMutatingFilter implements HttpServerFilter {
        @Override
        public Publisher<MutableHttpResponse<?>> doFilter(HttpRequest<?> request, ServerFilterChain chain) {
            return chain.proceed(request.mutate().header(MUTATED_HEADER, "true"));
        }

        @Override
        public int getOrder() {
            return Ordered.HIGHEST_PRECEDENCE;
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class BatchListener implements ContentSecurityPolicyReportHandler {
        private final List<List<ContentSecurityPolicyReport>> batches = new CopyOnWriteArrayList<>();
        private volatile String mutatedHeader;

        @Override
        public void handle(List<ContentSecurityPolicyReport> reports, HttpRequest<?> request) {
            batches.add(reports);
            mutatedHeader = request.getHeaders().get(MUTATED_HEADER);
        }
    }
}
