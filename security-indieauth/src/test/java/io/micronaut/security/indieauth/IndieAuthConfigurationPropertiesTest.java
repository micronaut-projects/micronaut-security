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
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IndieAuthConfigurationPropertiesTest {

    @Test
    void defaults() {
        try (ApplicationContext context = ApplicationContext.run()) {
            IndieAuthConfiguration configuration = context.getBean(IndieAuthConfiguration.class);
            assertTrue(configuration.isEnabled());
            assertNull(configuration.getClientId());
            assertEquals(List.of(), configuration.getScopes());
            assertFalse(configuration.isAllowHttp());
            assertFalse(configuration.isAllowPrivateAddresses());
            assertFalse(configuration.isAllowPort());
            assertTrue(configuration.isLegacyDiscovery());
            assertEquals(5, configuration.getMaxRedirects());
            assertEquals(1048576, configuration.getMaxResponseSize());
            assertEquals(Duration.ofSeconds(5), configuration.getConnectTimeout());
            assertEquals(Duration.ofSeconds(5), configuration.getReadTimeout());
            assertEquals("cookie", configuration.getPersistence());
            CookieIndieAuthRequestPersistenceConfiguration cookie = context.getBean(CookieIndieAuthRequestPersistenceConfiguration.class);
            assertEquals("INDIEAUTH_REQUEST", cookie.getCookieName());
            assertEquals(Duration.ofMinutes(5), cookie.getCookieMaxAge().orElseThrow());
        }
    }

    @Test
    void binding() {
        try (ApplicationContext context = ApplicationContext.run(Map.ofEntries(
            Map.entry("micronaut.security.indieauth.enabled", true),
            Map.entry("micronaut.security.indieauth.client-id", "https://app.example/"),
            Map.entry("micronaut.security.indieauth.scopes", "profile,email"),
            Map.entry("micronaut.security.indieauth.allow-http", true),
            Map.entry("micronaut.security.indieauth.allow-private-addresses", true),
            Map.entry("micronaut.security.indieauth.allow-port", true),
            Map.entry("micronaut.security.indieauth.legacy-discovery", false),
            Map.entry("micronaut.security.indieauth.max-redirects", 2),
            Map.entry("micronaut.security.indieauth.max-response-size", 2048),
            Map.entry("micronaut.security.indieauth.connect-timeout", "2s"),
            Map.entry("micronaut.security.indieauth.read-timeout", "3s"),
            Map.entry("micronaut.security.indieauth.persistence", "session"),
            Map.entry("micronaut.security.indieauth.cookie.cookie-name", "IA")))) {
            IndieAuthConfiguration configuration = context.getBean(IndieAuthConfiguration.class);
            assertEquals("https://app.example/", configuration.getClientId());
            assertEquals(List.of("profile", "email"), configuration.getScopes());
            assertTrue(configuration.isAllowHttp());
            assertTrue(configuration.isAllowPrivateAddresses());
            assertTrue(configuration.isAllowPort());
            assertFalse(configuration.isLegacyDiscovery());
            assertEquals(2, configuration.getMaxRedirects());
            assertEquals(2048, configuration.getMaxResponseSize());
            assertEquals(Duration.ofSeconds(2), configuration.getConnectTimeout());
            assertEquals(Duration.ofSeconds(3), configuration.getReadTimeout());
            assertEquals("session", configuration.getPersistence());
            // the cookie persistence is replaced by the session one
            assertFalse(context.containsBean(CookieIndieAuthRequestPersistenceConfiguration.class));
        }
        try (ApplicationContext context = ApplicationContext.run(Map.of(
            "micronaut.security.indieauth.enabled", false,
            "micronaut.security.indieauth.cookie.cookie-name", "IA"))) {
            assertFalse(context.containsBean(IndieAuthConfiguration.class));
        }
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.indieauth.cookie.cookie-name", "IA"))) {
            assertEquals("IA", context.getBean(CookieIndieAuthRequestPersistenceConfiguration.class).getCookieName());
        }
    }

    @Test
    void missingClientIdWarningOnlyWithoutClientId() {
        try (ApplicationContext context = ApplicationContext.run()) {
            assertTrue(context.containsBean(MissingClientIdWarning.class));
        }
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.indieauth.client-id", "https://app.example/"))) {
            assertFalse(context.containsBean(MissingClientIdWarning.class));
        }
    }
}
