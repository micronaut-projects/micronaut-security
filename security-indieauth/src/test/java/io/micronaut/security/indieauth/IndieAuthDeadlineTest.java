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

import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A login is bounded as a whole, not only request by request: twice the connect timeout plus the read timeout.
 */
class IndieAuthDeadlineTest {

    @Test
    void slowRedirectChainFailsAtTheDeadline() {
        try (IndieWeb web = new IndieWeb();
             IndieAuthApp app = new IndieAuthApp(Map.of(
                 "micronaut.security.indieauth.connect-timeout", "1s",
                 "micronaut.security.indieauth.read-timeout", "1s",
                 "micronaut.security.indieauth.max-redirects", 20))) {
            // every hop is within the read timeout, the chain is not within the 4 s deadline
            for (int i = 0; i < 20; i++) {
                String next = "/hop/" + (i + 1);
                web.route("GET", "/hop/" + i, (request, form) -> Mono.<HttpResponse<?>>just(
                    HttpResponse.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, next)).delayElement(Duration.ofMillis(700)));
            }
            long start = System.nanoTime();
            HttpResponse<?> response = app.login(web.url("/hop/0"));
            Duration elapsed = Duration.ofNanos(System.nanoTime() - start);
            assertEquals(HttpStatus.SEE_OTHER, response.status());
            assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(response));
            assertTrue(elapsed.compareTo(Duration.ofSeconds(7)) < 0, elapsed.toString());
        }
    }
}
