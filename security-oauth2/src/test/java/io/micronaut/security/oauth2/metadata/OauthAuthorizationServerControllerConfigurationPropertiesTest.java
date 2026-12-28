package io.micronaut.security.oauth2.metadata;

import io.micronaut.context.ApplicationContext;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class OauthAuthorizationServerControllerConfigurationPropertiesTest {

    @Test
    void issuerIsNullByDefault() {
        try (ApplicationContext context = ApplicationContext.run()) {
            OauthAuthorizationServerControllerConfiguration configuration = context.getBean(OauthAuthorizationServerControllerConfiguration.class);
            assertNull(configuration.getIssuer());
            assertNull(configuration.getScopesSupported());
            assertEquals(List.of("S256"), configuration.getCodeChallengeMethodsSupported());
        }
    }

    @Test
    void issuerIsBoundFromConfiguration() {
        Map<String, Object> properties = Map.of("micronaut.security.endpoints.oauth.server.issuer", "https://auth.example.com");
        try (ApplicationContext context = ApplicationContext.run(properties)) {
            OauthAuthorizationServerControllerConfiguration configuration = context.getBean(OauthAuthorizationServerControllerConfiguration.class);
            assertEquals("https://auth.example.com", configuration.getIssuer());
        }
    }

    @Test
    void scopesSupportedIsBoundFromConfiguration() {
        Map<String, Object> properties = Map.of("micronaut.security.endpoints.oauth.server.scopes-supported", List.of("openid", "profile", "mcp"));
        try (ApplicationContext context = ApplicationContext.run(properties)) {
            OauthAuthorizationServerControllerConfiguration configuration = context.getBean(OauthAuthorizationServerControllerConfiguration.class);
            assertEquals(List.of("openid", "profile", "mcp"), configuration.getScopesSupported());
        }
    }

    @Test
    void codeChallengeMethodsSupportedIsBoundFromConfiguration() {
        Map<String, Object> properties = Map.of("micronaut.security.endpoints.oauth.server.code-challenge-methods-supported", List.of("plain", "S256"));
        try (ApplicationContext context = ApplicationContext.run(properties)) {
            OauthAuthorizationServerControllerConfiguration configuration = context.getBean(OauthAuthorizationServerControllerConfiguration.class);
            assertEquals(List.of("plain", "S256"), configuration.getCodeChallengeMethodsSupported());
        }
    }
}
