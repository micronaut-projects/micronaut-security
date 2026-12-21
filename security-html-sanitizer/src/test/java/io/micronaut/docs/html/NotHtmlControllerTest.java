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
package io.micronaut.docs.html;

import io.micronaut.context.annotation.Property;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Property(name = "spec.name", value = "NotHtmlControllerTest")
@MicronautTest
class NotHtmlControllerTest {

    @Inject
    @Client("/")
    HttpClient httpClient;

    @Test
    void plainTextBodyIsAccepted() {
        BlockingHttpClient client = httpClient.toBlocking();

        assertEquals(HttpStatus.OK, client.exchange(HttpRequest.POST("/tournaments",
            new TournamentCreate("O'Brien Open", "Torre & Alfil", List.of("AT&T")))).getStatus());
    }

    @Test
    void htmlInTheBodyIsABadRequest() {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpRequest<TournamentCreate> request = HttpRequest.POST("/tournaments",
            new TournamentCreate("<b>Open</b>", null, List.of("blitz", "<i>rapid</i>")));

        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(request, Argument.STRING, Argument.STRING));

        assertEquals(HttpStatus.BAD_REQUEST, e.getStatus());
        String body = e.getResponse().getBody(String.class).orElseThrow();
        assertTrue(body.contains("tournament.name: must not contain HTML"), body);
        assertTrue(body.contains("tournament.tags[1]: must not contain HTML"), body);
    }

    @Test
    void messageFollowsTheLocaleOfTheRequest() {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpRequest<TournamentCreate> request = HttpRequest.POST("/tournaments",
            new TournamentCreate("<b>Open</b>", null, List.of())).header(HttpHeaders.ACCEPT_LANGUAGE, "es-ES");

        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(request, Argument.STRING, Argument.STRING));

        assertEquals(HttpStatus.BAD_REQUEST, e.getStatus());
        String body = e.getResponse().getBody(String.class).orElseThrow();
        assertTrue(body.contains("tournament.name: no debe contener HTML"), body);
    }
}
