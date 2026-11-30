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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Sections 3.2 to 3.4: profile URL validation and canonicalization.
 */
class IndieAuthUrlsTest {

    @ParameterizedTest
    @CsvSource({
        "example.com, https://example.com/",
        "Example.COM, https://example.com/",
        "  example.com/alice  , https://example.com/alice",
        "https://example.com, https://example.com/",
        "HTTPS://EXAMPLE.com/Alice/, https://example.com/Alice/",
        "https://example.com/?q=1, https://example.com/?q=1",
        "https://example.com/a/b/, https://example.com/a/b/",
        "https://sub.example.com/user/, https://sub.example.com/user/"
    })
    void canonicalProfileUrl(String input, String expected) {
        assertEquals(URI.create(expected), IndieAuthUrls.canonicalProfileUrl(input, false, false));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "http://example.com/", "ftp://example.com/", "mailto:alice@example.com",
        "https://example.com/#me", "https://example.com/#", "https://alice:secret@example.com/", "https://alice@example.com/",
        "https://example.com:8443/", "https://example.com/./", "https://example.com/a/../", "https://example.com/%2e%2E/",
        "https://example.com/.%2e/x", "https://127.0.0.1/", "https://[::1]/", "https://10.0.0.1/", "127.0.0.1",
        "https://exa mple.com/", "https:///path", "https://example.com/a/.."})
    void invalidProfileUrl(String input) {
        assertNull(IndieAuthUrls.canonicalProfileUrl(input, false, false));
    }

    @Test
    void tooLongProfileUrl() {
        String path = "/" + "a".repeat(IndieAuthUrls.MAX_LENGTH - "https://example.com/".length());
        assertEquals(IndieAuthUrls.MAX_LENGTH, ("https://example.com" + path).length());
        assertEquals(URI.create("https://example.com" + path), IndieAuthUrls.canonicalProfileUrl("https://example.com" + path, false, false));
        assertNull(IndieAuthUrls.canonicalProfileUrl("https://example.com" + path + "a", false, false));
    }

    @Test
    void nullProfileUrl() {
        assertNull(IndieAuthUrls.canonicalProfileUrl(null, false, false));
    }

    @Test
    void httpAndPortWhenAllowed() {
        assertEquals(URI.create("http://example.com:8080/"), IndieAuthUrls.canonicalProfileUrl("http://Example.com:8080", true, true));
        assertNull(IndieAuthUrls.canonicalProfileUrl("http://example.com:8080/", true, false));
        assertNull(IndieAuthUrls.canonicalProfileUrl("http://example.com/", false, true));
    }

    @Test
    void clientId() {
        // section 3.3: unlike a profile URL, a client identifier may have a port and a loopback address
        assertEquals("https://app.example:8443/", IndieAuthUrls.canonicalClientId("https://app.example:8443/"));
        assertEquals("http://127.0.0.1/", IndieAuthUrls.canonicalClientId("http://127.0.0.1/"));
        assertNull(IndieAuthUrls.canonicalClientId(null));
        assertNull(IndieAuthUrls.canonicalClientId("https://192.168.1.1/"));
        // section 3.4: a missing path is the path /
        assertEquals("https://app.example/", IndieAuthUrls.canonicalClientId("https://app.example"));
        assertEquals("https://app.example/?x=1", IndieAuthUrls.canonicalClientId("https://app.example?x=1"));
    }
}
