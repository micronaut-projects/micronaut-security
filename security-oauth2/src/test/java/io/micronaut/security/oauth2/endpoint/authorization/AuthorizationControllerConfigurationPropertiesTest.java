package io.micronaut.security.oauth2.endpoint.authorization;

import io.micronaut.context.ApplicationContext;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthorizationControllerConfigurationPropertiesTest {

    private static final String PREFIX = "micronaut.security.endpoints.oauth.authorization";

    @Test
    void defaults() {
        try (ApplicationContext context = ApplicationContext.run()) {
            AuthorizationControllerConfiguration configuration = context.getBean(AuthorizationControllerConfiguration.class);

            assertTrue(configuration.isEnabled());
            assertEquals("/oauth/authorize", configuration.getPath());
            assertEquals(Duration.ofSeconds(60), configuration.getCodeExpiration());
            assertTrue(configuration.isPkceRequired());
        }
    }

    @Test
    void bindsConfiguration() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(
            PREFIX + ".enabled", "false",
            PREFIX + ".path", "/authorize",
            PREFIX + ".code-expiration", "5m",
            PREFIX + ".pkce-required", "false"))) {
            AuthorizationControllerConfiguration configuration = context.getBean(AuthorizationControllerConfiguration.class);

            assertFalse(configuration.isEnabled());
            assertEquals("/authorize", configuration.getPath());
            assertEquals(Duration.ofMinutes(5), configuration.getCodeExpiration());
            assertFalse(configuration.isPkceRequired());
        }
    }

    @Test
    void emptyPathKeepsTheDefault() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(PREFIX + ".path", ""))) {
            assertEquals("/oauth/authorize", context.getBean(AuthorizationControllerConfiguration.class).getPath());
        }
    }
}
