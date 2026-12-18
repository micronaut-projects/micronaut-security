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

import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.annotation.ClientFilter;
import io.micronaut.http.annotation.RequestFilter;
import io.micronaut.http.client.HttpClient;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.net.URL;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Application client filters that match every request apply to the IndieAuth requests too, but the credentials they
 * add are removed before the requests reach hosts that users chose.
 */
class IndieAuthCredentialsFilterTest {

    private static final String FILTER = "indieauth-test.credentials-filter";

    @Test
    void credentialsAreRemovedFromIndieAuthRequestsOnly() throws Exception {
        try (IndieWeb web = new IndieWeb(); IndieAuthApp app = new IndieAuthApp(Map.of(FILTER, true))) {
            IndieWeb.AuthServer authServer = web.authServer("/as/");
            Map<String, String> seen = new ConcurrentHashMap<>();
            web.route("GET", "/alice/", (request, form) -> {
                request.getHeaders().forEach((name, values) -> seen.put(name.toLowerCase(), values.getFirst()));
                return Mono.just(HttpResponse.ok("<html><head><link rel=\"indieauth-metadata\" href=\"" + authServer.metadataUrl() + "\"></head></html>")
                    .contentType(MediaType.TEXT_HTML_TYPE));
            });

            assertEquals(HttpStatus.FOUND, app.login(web.url("/alice/")).status());
            // the IndieAuth request kept the other headers of the application filter, without the credentials
            assertEquals("trace-id", seen.get("x-trace"));
            assertNull(seen.get("authorization"));
            assertNull(seen.get("cookie"));
            assertNull(seen.get("proxy-authorization"));

            // the other clients of the application still send them
            seen.clear();
            try (HttpClient client = app.server.getApplicationContext().createBean(HttpClient.class, new URL(web.url("")))) {
                client.toBlocking().exchange(HttpRequest.GET("/alice/"), String.class);
            }
            assertEquals("Bearer application-token", seen.get("authorization"));
        }
    }

    @Requires(property = FILTER, value = "true")
    @ClientFilter(ClientFilter.MATCH_ALL_PATTERN)
    static class ApplicationCredentialsFilter {
        @RequestFilter
        void filter(MutableHttpRequest<?> request) {
            request.header(HttpHeaders.AUTHORIZATION, "Bearer application-token")
                .header(HttpHeaders.COOKIE, "SESSION=application")
                .header(HttpHeaders.PROXY_AUTHORIZATION, "Basic application")
                .header("X-Trace", "trace-id");
        }
    }
}
