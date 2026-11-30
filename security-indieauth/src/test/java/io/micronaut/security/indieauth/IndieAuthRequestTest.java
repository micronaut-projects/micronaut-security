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

import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class IndieAuthRequestTest {

    @Test
    void roundTrip() {
        IndieAuthRequest request = new IndieAuthRequest(URI.create("https://alice.example/"), URI.create("https://auth.example/auth?x=1"), "https://auth.example/");
        assertEquals(request, IndieAuthRequest.decode(request.encode()));
        IndieAuthRequest legacy = new IndieAuthRequest(URI.create("https://alice.example/"), URI.create("https://auth.example/auth"), null);
        assertEquals(legacy, IndieAuthRequest.decode(legacy.encode()));
    }

    @Test
    void invalid() {
        assertNull(IndieAuthRequest.decode(null));
        assertNull(IndieAuthRequest.decode("a.b"));
        assertNull(IndieAuthRequest.decode("!!.!!.!!"));
        assertNull(IndieAuthRequest.decode("aHR0cDovL2EgYg.aHR0cHM6Ly9hLmV4YW1wbGUv."));
    }
}
