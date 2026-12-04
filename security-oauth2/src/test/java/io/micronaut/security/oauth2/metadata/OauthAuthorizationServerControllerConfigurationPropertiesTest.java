package io.micronaut.security.oauth2.metadata;

import io.micronaut.context.ApplicationContext;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class OauthAuthorizationServerControllerConfigurationPropertiesTest {

    @Test
    void issuerIsNullByDefault() {
        try (ApplicationContext context = ApplicationContext.run()) {
            OauthAuthorizationServerControllerConfiguration configuration = context.getBean(OauthAuthorizationServerControllerConfiguration.class);
            assertNull(configuration.getIssuer());
        }
    }

    @Test
    void issuerIsBoundFromConfiguration() {
        Map<String, Object> properties = Map.of("micronaut.security.endpoints.oauth-authorization-server.issuer", "https://auth.example.com");
        try (ApplicationContext context = ApplicationContext.run(properties)) {
            OauthAuthorizationServerControllerConfiguration configuration = context.getBean(OauthAuthorizationServerControllerConfiguration.class);
            assertEquals("https://auth.example.com", configuration.getIssuer());
        }
    }
}
