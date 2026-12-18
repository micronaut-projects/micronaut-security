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

import io.micronaut.http.HttpResponse;
import io.micronaut.http.client.exceptions.HttpClientException;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeoutException;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The logged reasons name the failure without the URLs or values in exception messages.
 */
class IndieAuthClientReasonTest {

    @Test
    void reasons() {
        assertEquals("step failed", IndieAuthClient.reason(new IndieAuthException("step failed")));
        assertEquals("A host resolves to a blocked address", IndieAuthClient.reason(
            new HttpClientException("Connect Error: https://secret.example/", new IndieAuthAddressResolverGroup.BlockedAddressException("secret.example"))));
        assertEquals("Unexpected HTTP status 404", IndieAuthClient.reason(
            new HttpClientResponseException("Not Found https://secret.example/", HttpResponse.notFound())));
        assertEquals("The sign-in did not complete in time", IndieAuthClient.reason(new TimeoutException("Did not observe any item")));
        assertEquals("IllegalStateException", IndieAuthClient.reason(new IllegalStateException("https://secret.example/")));
    }
}
