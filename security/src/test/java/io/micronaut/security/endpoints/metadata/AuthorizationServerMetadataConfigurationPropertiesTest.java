package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthorizationServerMetadataConfigurationPropertiesTest {

    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;

    @Test
    void everyPropertyBinds() {
        Map<String, Object> properties = new HashMap<>();
        properties.put(PREFIX + ".enabled", true);
        properties.put(PREFIX + ".issuer", "https://as.example.com");
        properties.put(PREFIX + ".authorization-endpoint", "/authorize");
        properties.put(PREFIX + ".token-endpoint", "/token");
        properties.put(PREFIX + ".jwks-uri", "/jwks");
        properties.put(PREFIX + ".registration-endpoint", "/register");
        properties.put(PREFIX + ".scopes-supported", "openid,profile");
        properties.put(PREFIX + ".response-types-supported", List.of("code", "token"));
        properties.put(PREFIX + ".response-modes-supported", "query");
        properties.put(PREFIX + ".grant-types-supported", "authorization_code");
        properties.put(PREFIX + ".token-endpoint-auth-methods-supported", "client_secret_basic");
        properties.put(PREFIX + ".token-endpoint-auth-signing-alg-values-supported", "RS256");
        properties.put(PREFIX + ".service-documentation", "https://as.example.com/docs");
        properties.put(PREFIX + ".ui-locales-supported", "en,es");
        properties.put(PREFIX + ".op-policy-uri", "https://as.example.com/policy");
        properties.put(PREFIX + ".op-tos-uri", "https://as.example.com/tos");
        properties.put(PREFIX + ".revocation-endpoint", "/revoke");
        properties.put(PREFIX + ".revocation-endpoint-auth-methods-supported", "client_secret_post");
        properties.put(PREFIX + ".revocation-endpoint-auth-signing-alg-values-supported", "ES256");
        properties.put(PREFIX + ".introspection-endpoint", "/introspect");
        properties.put(PREFIX + ".introspection-endpoint-auth-methods-supported", "private_key_jwt");
        properties.put(PREFIX + ".introspection-endpoint-auth-signing-alg-values-supported", "PS256");
        properties.put(PREFIX + ".code-challenge-methods-supported", "S256");
        try (ApplicationContext context = ApplicationContext.run(properties)) {
            AuthorizationServerMetadataConfiguration configuration = context.getBean(AuthorizationServerMetadataConfiguration.class);
            assertTrue(configuration.isEnabled());
            assertEquals("https://as.example.com", configuration.getIssuer());
            assertEquals("/authorize", configuration.getAuthorizationEndpoint());
            assertEquals("/token", configuration.getTokenEndpoint());
            assertEquals("/jwks", configuration.getJwksUri());
            assertEquals("/register", configuration.getRegistrationEndpoint());
            assertEquals(List.of("openid", "profile"), configuration.getScopesSupported());
            assertEquals(List.of("code", "token"), configuration.getResponseTypesSupported());
            assertEquals(List.of("query"), configuration.getResponseModesSupported());
            assertEquals(List.of("authorization_code"), configuration.getGrantTypesSupported());
            assertEquals(List.of("client_secret_basic"), configuration.getTokenEndpointAuthMethodsSupported());
            assertEquals(List.of("RS256"), configuration.getTokenEndpointAuthSigningAlgValuesSupported());
            assertEquals("https://as.example.com/docs", configuration.getServiceDocumentation());
            assertEquals(List.of("en", "es"), configuration.getUiLocalesSupported());
            assertEquals("https://as.example.com/policy", configuration.getOpPolicyUri());
            assertEquals("https://as.example.com/tos", configuration.getOpTosUri());
            assertEquals("/revoke", configuration.getRevocationEndpoint());
            assertEquals(List.of("client_secret_post"), configuration.getRevocationEndpointAuthMethodsSupported());
            assertEquals(List.of("ES256"), configuration.getRevocationEndpointAuthSigningAlgValuesSupported());
            assertEquals("/introspect", configuration.getIntrospectionEndpoint());
            assertEquals(List.of("private_key_jwt"), configuration.getIntrospectionEndpointAuthMethodsSupported());
            assertEquals(List.of("PS256"), configuration.getIntrospectionEndpointAuthSigningAlgValuesSupported());
            assertEquals(List.of("S256"), configuration.getCodeChallengeMethodsSupported());
        }
    }

    @Test
    void defaults() {
        AuthorizationServerMetadataConfigurationProperties configuration = new AuthorizationServerMetadataConfigurationProperties();
        assertEquals(false, configuration.isEnabled());
        assertNull(configuration.getIssuer());
        assertNull(configuration.getTokenEndpoint());
        assertEquals(List.of(), configuration.getResponseTypesSupported());
        assertEquals(List.of(), configuration.getScopesSupported());
    }

    @Test
    void blankStringsAndNullListsAreUnset() {
        AuthorizationServerMetadataConfigurationProperties configuration = new AuthorizationServerMetadataConfigurationProperties();
        configuration.setIssuer(" ");
        configuration.setScopesSupported(List.of("openid"));
        configuration.setScopesSupported(null);
        assertNull(configuration.getIssuer());
        assertEquals(List.of(), configuration.getScopesSupported());
    }

    @Test
    void everySetterNormalisesBlankValues() {
        AuthorizationServerMetadataConfigurationProperties configuration = new AuthorizationServerMetadataConfigurationProperties();
        configuration.setIssuer(" ");
        assertNull(configuration.getIssuer());
        configuration.setAuthorizationEndpoint(" ");
        assertNull(configuration.getAuthorizationEndpoint());
        configuration.setTokenEndpoint(" ");
        assertNull(configuration.getTokenEndpoint());
        configuration.setJwksUri(" ");
        assertNull(configuration.getJwksUri());
        configuration.setRegistrationEndpoint(" ");
        assertNull(configuration.getRegistrationEndpoint());
        configuration.setServiceDocumentation(" ");
        assertNull(configuration.getServiceDocumentation());
        configuration.setOpPolicyUri(" ");
        assertNull(configuration.getOpPolicyUri());
        configuration.setOpTosUri(" ");
        assertNull(configuration.getOpTosUri());
        configuration.setRevocationEndpoint(" ");
        assertNull(configuration.getRevocationEndpoint());
        configuration.setIntrospectionEndpoint(" ");
        assertNull(configuration.getIntrospectionEndpoint());
        configuration.setScopesSupported(null);
        assertEquals(List.of(), configuration.getScopesSupported());
        configuration.setScopesSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getScopesSupported());
        configuration.setResponseTypesSupported(null);
        assertEquals(List.of(), configuration.getResponseTypesSupported());
        configuration.setResponseTypesSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getResponseTypesSupported());
        configuration.setResponseModesSupported(null);
        assertEquals(List.of(), configuration.getResponseModesSupported());
        configuration.setResponseModesSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getResponseModesSupported());
        configuration.setGrantTypesSupported(null);
        assertEquals(List.of(), configuration.getGrantTypesSupported());
        configuration.setGrantTypesSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getGrantTypesSupported());
        configuration.setTokenEndpointAuthMethodsSupported(null);
        assertEquals(List.of(), configuration.getTokenEndpointAuthMethodsSupported());
        configuration.setTokenEndpointAuthMethodsSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getTokenEndpointAuthMethodsSupported());
        configuration.setTokenEndpointAuthSigningAlgValuesSupported(null);
        assertEquals(List.of(), configuration.getTokenEndpointAuthSigningAlgValuesSupported());
        configuration.setTokenEndpointAuthSigningAlgValuesSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getTokenEndpointAuthSigningAlgValuesSupported());
        configuration.setUiLocalesSupported(null);
        assertEquals(List.of(), configuration.getUiLocalesSupported());
        configuration.setUiLocalesSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getUiLocalesSupported());
        configuration.setRevocationEndpointAuthMethodsSupported(null);
        assertEquals(List.of(), configuration.getRevocationEndpointAuthMethodsSupported());
        configuration.setRevocationEndpointAuthMethodsSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getRevocationEndpointAuthMethodsSupported());
        configuration.setRevocationEndpointAuthSigningAlgValuesSupported(null);
        assertEquals(List.of(), configuration.getRevocationEndpointAuthSigningAlgValuesSupported());
        configuration.setRevocationEndpointAuthSigningAlgValuesSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getRevocationEndpointAuthSigningAlgValuesSupported());
        configuration.setIntrospectionEndpointAuthMethodsSupported(null);
        assertEquals(List.of(), configuration.getIntrospectionEndpointAuthMethodsSupported());
        configuration.setIntrospectionEndpointAuthMethodsSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getIntrospectionEndpointAuthMethodsSupported());
        configuration.setIntrospectionEndpointAuthSigningAlgValuesSupported(null);
        assertEquals(List.of(), configuration.getIntrospectionEndpointAuthSigningAlgValuesSupported());
        configuration.setIntrospectionEndpointAuthSigningAlgValuesSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getIntrospectionEndpointAuthSigningAlgValuesSupported());
        configuration.setCodeChallengeMethodsSupported(null);
        assertEquals(List.of(), configuration.getCodeChallengeMethodsSupported());
        configuration.setCodeChallengeMethodsSupported(List.of("", "a", " "));
        assertEquals(List.of("a"), configuration.getCodeChallengeMethodsSupported());
    }
}
