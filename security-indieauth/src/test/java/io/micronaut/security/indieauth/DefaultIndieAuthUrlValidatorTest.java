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

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultIndieAuthUrlValidatorTest {

    private static IndieAuthUrlValidator validator(boolean allowHttp, boolean allowPrivateAddresses) {
        IndieAuthConfigurationProperties configuration = new IndieAuthConfigurationProperties();
        configuration.setAllowHttp(allowHttp);
        configuration.setAllowPrivateAddresses(allowPrivateAddresses);
        return new DefaultIndieAuthUrlValidator(configuration);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://example.com/", "HTTPS://example.com:8443/auth?x=1", "https://93.184.216.34/auth", "https://[2606:4700::1]/"})
    void allowedByDefault(String url) {
        assertTrue(validator(false, false).isAllowed(URI.create(url)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://example.com/", "ftp://example.com/", "/relative", "mailto:a@example.com",
        "https://user@example.com/", "https:///path", "https://localhost/", "https://LOCALHOST./", "https://app.localhost/",
        "https://127.0.0.1/", "https://127.1/", "https://2130706433/", "https://[::1]/", "https://10.0.0.1/",
        "https://169.254.169.254/latest/meta-data/", "https://[fc00::1]/", "https://[::ffff:127.0.0.1]/", "https://100.64.0.1/"})
    void rejectedByDefault(String url) {
        assertFalse(validator(false, false).isAllowed(URI.create(url)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:8080/", "https://127.0.0.1/", "http://[::1]/", "http://10.0.0.1/"})
    void allowedForDevelopment(String url) {
        assertTrue(validator(true, true).isAllowed(URI.create(url)));
        assertFalse(validator(false, true).isAllowed(URI.create(url.replace("https:", "ftp:").replace("http:", "ftp:"))));
    }
}
