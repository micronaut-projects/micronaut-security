package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.json.JsonMapper;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthorizationServerMetadataTest {

    private static ApplicationContext context;
    private static JsonMapper jsonMapper;

    @BeforeAll
    static void start() {
        context = ApplicationContext.run();
        jsonMapper = context.getBean(JsonMapper.class);
    }

    @AfterAll
    static void stop() {
        context.close();
    }

    static AuthorizationServerMetadata full() {
        return AuthorizationServerMetadata.builder()
            .issuer("https://as.example.com")
            .authorizationEndpoint("https://as.example.com/authorize")
            .tokenEndpoint("https://as.example.com/token")
            .jwksUri("https://as.example.com/keys")
            .registrationEndpoint("https://as.example.com/register")
            .scopesSupported(List.of("openid"))
            .responseTypesSupported(List.of("code"))
            .responseModesSupported(List.of("query"))
            .grantTypesSupported(List.of("authorization_code"))
            .tokenEndpointAuthMethodsSupported(List.of("client_secret_basic"))
            .tokenEndpointAuthSigningAlgValuesSupported(List.of("RS256"))
            .serviceDocumentation("https://as.example.com/docs")
            .uiLocalesSupported(List.of("en"))
            .opPolicyUri("https://as.example.com/policy")
            .opTosUri("https://as.example.com/tos")
            .revocationEndpoint("https://as.example.com/revoke")
            .revocationEndpointAuthMethodsSupported(List.of("client_secret_post"))
            .revocationEndpointAuthSigningAlgValuesSupported(List.of("ES256"))
            .introspectionEndpoint("https://as.example.com/introspect")
            .introspectionEndpointAuthMethodsSupported(List.of("private_key_jwt"))
            .introspectionEndpointAuthSigningAlgValuesSupported(List.of("PS256"))
            .codeChallengeMethodsSupported(List.of("S256"))
            .additionalClaim("signed_metadata", "jwt")
            .additionalClaim("require_pushed_authorization_requests", true)
            .build();
    }

    @Test
    void gettersReturnTheBuilderValues() {
        AuthorizationServerMetadata metadata = full();
        assertEquals("https://as.example.com", metadata.getIssuer());
        assertEquals("https://as.example.com/authorize", metadata.getAuthorizationEndpoint());
        assertEquals("https://as.example.com/token", metadata.getTokenEndpoint());
        assertEquals("https://as.example.com/keys", metadata.getJwksUri());
        assertEquals("https://as.example.com/register", metadata.getRegistrationEndpoint());
        assertEquals(List.of("openid"), metadata.getScopesSupported());
        assertEquals(List.of("code"), metadata.getResponseTypesSupported());
        assertEquals(List.of("query"), metadata.getResponseModesSupported());
        assertEquals(List.of("authorization_code"), metadata.getGrantTypesSupported());
        assertEquals(List.of("client_secret_basic"), metadata.getTokenEndpointAuthMethodsSupported());
        assertEquals(List.of("RS256"), metadata.getTokenEndpointAuthSigningAlgValuesSupported());
        assertEquals("https://as.example.com/docs", metadata.getServiceDocumentation());
        assertEquals(List.of("en"), metadata.getUiLocalesSupported());
        assertEquals("https://as.example.com/policy", metadata.getOpPolicyUri());
        assertEquals("https://as.example.com/tos", metadata.getOpTosUri());
        assertEquals("https://as.example.com/revoke", metadata.getRevocationEndpoint());
        assertEquals(List.of("client_secret_post"), metadata.getRevocationEndpointAuthMethodsSupported());
        assertEquals(List.of("ES256"), metadata.getRevocationEndpointAuthSigningAlgValuesSupported());
        assertEquals("https://as.example.com/introspect", metadata.getIntrospectionEndpoint());
        assertEquals(List.of("private_key_jwt"), metadata.getIntrospectionEndpointAuthMethodsSupported());
        assertEquals(List.of("PS256"), metadata.getIntrospectionEndpointAuthSigningAlgValuesSupported());
        assertEquals(List.of("S256"), metadata.getCodeChallengeMethodsSupported());
        assertEquals(Map.of("signed_metadata", "jwt", "require_pushed_authorization_requests", true), metadata.getAdditionalClaims());
        assertThrows(UnsupportedOperationException.class, () -> metadata.getAdditionalClaims().put("x", "y"));
    }

    @Test
    void toBuilderCopiesEveryValue() {
        AuthorizationServerMetadata metadata = full();
        AuthorizationServerMetadata copy = metadata.toBuilder().build();
        assertEquals(metadata, copy);
        assertEquals(metadata.hashCode(), copy.hashCode());
        assertEquals(metadata.toString(), copy.toString());
        assertTrue(metadata.toString().contains("token_endpoint=https://as.example.com/token"));
        assertTrue(metadata.toString().contains("signed_metadata=jwt"));
    }

    @Test
    void equalsComparesEveryValue() {
        AuthorizationServerMetadata metadata = full();
        assertEquals(metadata, metadata);
        assertNotEquals(metadata, null);
        assertNotEquals(metadata, "https://as.example.com");
        assertNotEquals(metadata, metadata.toBuilder().issuer("https://other.example.com").build());
        assertNotEquals(metadata, metadata.toBuilder().codeChallengeMethodsSupported(List.of("plain")).build());
        assertNotEquals(metadata, metadata.toBuilder().additionalClaim("signed_metadata", "other").build());
    }

    @Test
    void emptyValuesAreNormalisedToNull() {
        AuthorizationServerMetadata.Builder builder = AuthorizationServerMetadata.builder()
            .issuer("https://as.example.com")
            .tokenEndpoint("  ")
            .scopesSupported(List.of())
            .grantTypesSupported(null)
            .additionalClaim("x", "y")
            .additionalClaim("x", null);
        assertNull(builder.getTokenEndpoint());
        assertNull(builder.getScopesSupported());
        assertNull(builder.getGrantTypesSupported());
        assertTrue(builder.getAdditionalClaims().isEmpty());
        assertThrows(UnsupportedOperationException.class, () -> builder.getAdditionalClaims().put("x", "y"));
        AuthorizationServerMetadata metadata = builder.build();
        assertNull(metadata.getTokenEndpoint());
        assertNull(metadata.getScopesSupported());
    }

    @Test
    void builderCopiesLists() {
        ArrayList<String> scopes = new ArrayList<>(List.of("openid"));
        AuthorizationServerMetadata metadata = AuthorizationServerMetadata.builder()
            .issuer("https://as.example.com")
            .scopesSupported(scopes)
            .build();
        scopes.add("profile");
        assertEquals(List.of("openid"), metadata.getScopesSupported());
        assertThrows(UnsupportedOperationException.class, () -> metadata.getScopesSupported().add("email"));
    }

    @Test
    void emptyAdditionalClaimsAreRemoved() throws Exception {
        AuthorizationServerMetadata.Builder builder = AuthorizationServerMetadata.builder().issuer("https://as.example.com");
        for (Object empty : new Object[] {null, "", "  ", new StringBuilder(), List.of(), Map.of(), new String[0]}) {
            builder.additionalClaim("x", "value");
            builder.additionalClaim("x", empty);
            assertTrue(builder.getAdditionalClaims().isEmpty(), "not removed: " + empty);
        }
        builder.additionalClaim("list", List.of("a"))
            .additionalClaim("map", Map.of("a", "b"))
            .additionalClaim("array", new String[] {"a"})
            .additionalClaim("flag", false)
            .additionalClaim("number", 0);
        String json = new String(jsonMapper.writeValueAsBytes(builder.build()), StandardCharsets.UTF_8);
        JSONAssert.assertEquals("{\"issuer\":\"https://as.example.com\",\"list\":[\"a\"],\"map\":{\"a\":\"b\"},\"array\":[\"a\"],\"flag\":false,\"number\":0}",
            json, true);
    }

    @Test
    void everySerializedStandardClaimIsReservedForTheBuilder() throws Exception {
        AuthorizationServerMetadata.Builder withoutExtras = full().toBuilder()
            .additionalClaim("signed_metadata", null)
            .additionalClaim("require_pushed_authorization_requests", null);
        Map<?, ?> json = jsonMapper.readValue(jsonMapper.writeValueAsBytes(withoutExtras.build()), Map.class);
        assertEquals(22, json.size());
        for (Object name : json.keySet()) {
            assertThrows(IllegalArgumentException.class, () -> withoutExtras.additionalClaim((String) name, "x"), "not reserved: " + name);
        }
    }

    @Test
    void issuerIsRequired() {
        AuthorizationServerMetadata.Builder builder = AuthorizationServerMetadata.builder();
        NullPointerException ex = assertThrows(NullPointerException.class, builder::build);
        assertEquals("issuer must not be null", ex.getMessage());
    }

    @Test
    void additionalClaimsCannotShadowStandardClaims() {
        AuthorizationServerMetadata.Builder builder = AuthorizationServerMetadata.builder();
        assertThrows(IllegalArgumentException.class, () -> builder.additionalClaim("issuer", "https://evil.example"));
        assertThrows(IllegalArgumentException.class, () -> builder.additionalClaim("jwks_uri", "https://evil.example"));
        assertThrows(NullPointerException.class, () -> builder.additionalClaim(null, "x"));
    }

    @Test
    void serializesWithSnakeCaseNamesAndAdditionalClaims() throws Exception {
        String json = new String(jsonMapper.writeValueAsBytes(full()), StandardCharsets.UTF_8);
        String expected = """
            {
              "issuer": "https://as.example.com",
              "authorization_endpoint": "https://as.example.com/authorize",
              "token_endpoint": "https://as.example.com/token",
              "jwks_uri": "https://as.example.com/keys",
              "registration_endpoint": "https://as.example.com/register",
              "scopes_supported": ["openid"],
              "response_types_supported": ["code"],
              "response_modes_supported": ["query"],
              "grant_types_supported": ["authorization_code"],
              "token_endpoint_auth_methods_supported": ["client_secret_basic"],
              "token_endpoint_auth_signing_alg_values_supported": ["RS256"],
              "service_documentation": "https://as.example.com/docs",
              "ui_locales_supported": ["en"],
              "op_policy_uri": "https://as.example.com/policy",
              "op_tos_uri": "https://as.example.com/tos",
              "revocation_endpoint": "https://as.example.com/revoke",
              "revocation_endpoint_auth_methods_supported": ["client_secret_post"],
              "revocation_endpoint_auth_signing_alg_values_supported": ["ES256"],
              "introspection_endpoint": "https://as.example.com/introspect",
              "introspection_endpoint_auth_methods_supported": ["private_key_jwt"],
              "introspection_endpoint_auth_signing_alg_values_supported": ["PS256"],
              "code_challenge_methods_supported": ["S256"],
              "signed_metadata": "jwt",
              "require_pushed_authorization_requests": true
            }""";
        JSONAssert.assertEquals(expected, json, true);
    }

    @Test
    void serializationOmitsAbsentClaims() throws Exception {
        AuthorizationServerMetadata metadata = AuthorizationServerMetadata.builder()
            .issuer("https://as.example.com")
            .scopesSupported(List.of())
            .build();
        String json = new String(jsonMapper.writeValueAsBytes(metadata), StandardCharsets.UTF_8);
        assertEquals("{\"issuer\":\"https://as.example.com\"}", json);
    }

    @Test
    void serializationIsStableAcrossToBuilder() throws Exception {
        AuthorizationServerMetadata metadata = full();
        assertEquals(new String(jsonMapper.writeValueAsBytes(metadata), StandardCharsets.UTF_8),
            new String(jsonMapper.writeValueAsBytes(metadata.toBuilder().build()), StandardCharsets.UTF_8));
    }

    @Test
    void equalsDetectsADifferenceInEveryClaim() {
        AuthorizationServerMetadata metadata = full();
        List<UnaryOperator<AuthorizationServerMetadata.Builder>> changes = List.of(
            b -> b.issuer("https://changed.example.com"),
            b -> b.authorizationEndpoint("https://changed.example.com"),
            b -> b.tokenEndpoint("https://changed.example.com"),
            b -> b.jwksUri("https://changed.example.com"),
            b -> b.registrationEndpoint("https://changed.example.com"),
            b -> b.scopesSupported(List.of("changed")),
            b -> b.responseTypesSupported(List.of("changed")),
            b -> b.responseModesSupported(List.of("changed")),
            b -> b.grantTypesSupported(List.of("changed")),
            b -> b.tokenEndpointAuthMethodsSupported(List.of("changed")),
            b -> b.tokenEndpointAuthSigningAlgValuesSupported(List.of("changed")),
            b -> b.serviceDocumentation("https://changed.example.com"),
            b -> b.uiLocalesSupported(List.of("changed")),
            b -> b.opPolicyUri("https://changed.example.com"),
            b -> b.opTosUri("https://changed.example.com"),
            b -> b.revocationEndpoint("https://changed.example.com"),
            b -> b.revocationEndpointAuthMethodsSupported(List.of("changed")),
            b -> b.revocationEndpointAuthSigningAlgValuesSupported(List.of("changed")),
            b -> b.introspectionEndpoint("https://changed.example.com"),
            b -> b.introspectionEndpointAuthMethodsSupported(List.of("changed")),
            b -> b.introspectionEndpointAuthSigningAlgValuesSupported(List.of("changed")),
            b -> b.codeChallengeMethodsSupported(List.of("changed")),
            b -> b.additionalClaim("signed_metadata", "changed")
        );
        for (UnaryOperator<AuthorizationServerMetadata.Builder> change : changes) {
            AuthorizationServerMetadata changed = change.apply(metadata.toBuilder()).build();
            assertNotEquals(metadata, changed);
            assertNotEquals(changed, metadata);
        }
    }

    @Test
    void builderGettersReturnTheValues() {
        AuthorizationServerMetadata metadata = full();
        AuthorizationServerMetadata.Builder builder = metadata.toBuilder();
        assertEquals(metadata.getIssuer(), builder.getIssuer());
        assertEquals(metadata.getAuthorizationEndpoint(), builder.getAuthorizationEndpoint());
        assertEquals(metadata.getTokenEndpoint(), builder.getTokenEndpoint());
        assertEquals(metadata.getJwksUri(), builder.getJwksUri());
        assertEquals(metadata.getRegistrationEndpoint(), builder.getRegistrationEndpoint());
        assertEquals(metadata.getScopesSupported(), builder.getScopesSupported());
        assertEquals(metadata.getResponseTypesSupported(), builder.getResponseTypesSupported());
        assertEquals(metadata.getResponseModesSupported(), builder.getResponseModesSupported());
        assertEquals(metadata.getGrantTypesSupported(), builder.getGrantTypesSupported());
        assertEquals(metadata.getTokenEndpointAuthMethodsSupported(), builder.getTokenEndpointAuthMethodsSupported());
        assertEquals(metadata.getTokenEndpointAuthSigningAlgValuesSupported(), builder.getTokenEndpointAuthSigningAlgValuesSupported());
        assertEquals(metadata.getServiceDocumentation(), builder.getServiceDocumentation());
        assertEquals(metadata.getUiLocalesSupported(), builder.getUiLocalesSupported());
        assertEquals(metadata.getOpPolicyUri(), builder.getOpPolicyUri());
        assertEquals(metadata.getOpTosUri(), builder.getOpTosUri());
        assertEquals(metadata.getRevocationEndpoint(), builder.getRevocationEndpoint());
        assertEquals(metadata.getRevocationEndpointAuthMethodsSupported(), builder.getRevocationEndpointAuthMethodsSupported());
        assertEquals(metadata.getRevocationEndpointAuthSigningAlgValuesSupported(), builder.getRevocationEndpointAuthSigningAlgValuesSupported());
        assertEquals(metadata.getIntrospectionEndpoint(), builder.getIntrospectionEndpoint());
        assertEquals(metadata.getIntrospectionEndpointAuthMethodsSupported(), builder.getIntrospectionEndpointAuthMethodsSupported());
        assertEquals(metadata.getIntrospectionEndpointAuthSigningAlgValuesSupported(), builder.getIntrospectionEndpointAuthSigningAlgValuesSupported());
        assertEquals(metadata.getCodeChallengeMethodsSupported(), builder.getCodeChallengeMethodsSupported());
        assertEquals(metadata.getAdditionalClaims(), builder.getAdditionalClaims());
    }
}
