package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.core.beans.BeanIntrospection;
import io.micronaut.core.beans.BeanProperty;
import io.micronaut.core.type.Argument;
import io.micronaut.json.JsonMapper;
import io.micronaut.json.tree.JsonNode;
import io.micronaut.serde.SerdeIntrospections;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.json.JSONException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.skyscreamer.jsonassert.JSONAssert;

import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(startApplication = false)
class ClientMetadataTest {

    private static final Map<String, Object> JWKS = Map.of("keys", List.of(Map.of(
        "kty", "RSA",
        "e", "AQAB",
        "kid", "2011-04-29",
        "n", "nj3YJwsLUFl9BmpAbkOswCNVx17Eh9wMO-_AReZwBqfaWFcfGHrZXsIV2VMCNVNU8Tpb4obUaSXcRcQ-VMsfQPJm9IzgtRdAY8NN8Xb7PEcYyklBjvTtuPbpzIaqyiUepzUXNDFuAOOkrIol3WmflPUUgMKULBN0EUd1fpOD70pRM0rlp_gg_WNUKoW1V-3keYUJoXH9NztEDm_D2MQXj9eGOJJ8yPgGL8PAZMLe2R7jb9TxOCPDED7tY_TU4nFPlxptw59A42mldEmViXsKQt60s1SLboazxFKveqXC_jpLUt22OC6GUG63p-REw-ZOr3r845z50wMuzifQrMI9bQ"
    )));

    private static final ClientMetadata ALL_PROPERTIES = new ClientMetadata(
        "https://client.example.org/client-metadata.json",
        List.of("https://client.example.org/callback", "https://client.example.org/callback2"),
        "client_secret_basic",
        List.of("client_secret_basic", "private_key_jwt"),
        "RS256",
        List.of("RS256", "ES256"),
        List.of("authorization_code", "refresh_token"),
        List.of("code"),
        "My Example Client",
        "https://client.example.org",
        "https://client.example.org/logo.png",
        "read write dolphin",
        List.of("ve7jtb@example.org", "mary@example.org"),
        "https://client.example.org/tos",
        "https://client.example.org/policy",
        "https://client.example.org/my_public_keys.jwks",
        JWKS,
        "4NRB1-0XZABZI9E6-5SM3R",
        "2.0.1",
        "eyJhbGciOiJFUzI1NiJ9.eyJzb2Z0d2FyZV9pZCI6IjROUkIxIn0.c2lnbmF0dXJl");

    static final String ALL_PROPERTIES_JSON = """
        {
          "client_id": "https://client.example.org/client-metadata.json",
          "redirect_uris": [
            "https://client.example.org/callback",
            "https://client.example.org/callback2"],
          "token_endpoint_auth_method": "client_secret_basic",
          "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"],
          "token_endpoint_auth_signing_alg": "RS256",
          "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256"],
          "grant_types": ["authorization_code", "refresh_token"],
          "response_types": ["code"],
          "client_name": "My Example Client",
          "client_uri": "https://client.example.org",
          "logo_uri": "https://client.example.org/logo.png",
          "scope": "read write dolphin",
          "contacts": ["ve7jtb@example.org", "mary@example.org"],
          "tos_uri": "https://client.example.org/tos",
          "policy_uri": "https://client.example.org/policy",
          "jwks_uri": "https://client.example.org/my_public_keys.jwks",
          "jwks": {"keys": [{
            "kty": "RSA",
            "e": "AQAB",
            "kid": "2011-04-29",
            "n": "nj3YJwsLUFl9BmpAbkOswCNVx17Eh9wMO-_AReZwBqfaWFcfGHrZXsIV2VMCNVNU8Tpb4obUaSXcRcQ-VMsfQPJm9IzgtRdAY8NN8Xb7PEcYyklBjvTtuPbpzIaqyiUepzUXNDFuAOOkrIol3WmflPUUgMKULBN0EUd1fpOD70pRM0rlp_gg_WNUKoW1V-3keYUJoXH9NztEDm_D2MQXj9eGOJJ8yPgGL8PAZMLe2R7jb9TxOCPDED7tY_TU4nFPlxptw59A42mldEmViXsKQt60s1SLboazxFKveqXC_jpLUt22OC6GUG63p-REw-ZOr3r845z50wMuzifQrMI9bQ"
          }]},
          "software_id": "4NRB1-0XZABZI9E6-5SM3R",
          "software_version": "2.0.1",
          "software_statement": "eyJhbGciOiJFUzI1NiJ9.eyJzb2Z0d2FyZV9pZCI6IjROUkIxIn0.c2lnbmF0dXJl"
        }
        """;

    @Test
    void isIntrospected() {
        BeanIntrospection<ClientMetadata> introspection = assertDoesNotThrow(() -> BeanIntrospection.getIntrospection(ClientMetadata.class));

        assertEquals(List.of(
            "clientId",
            "redirectUris",
            "tokenEndpointAuthMethod",
            "tokenEndpointAuthMethodsSupported",
            "tokenEndpointAuthSigningAlg",
            "tokenEndpointAuthSigningAlgValuesSupported",
            "grantTypes",
            "responseTypes",
            "clientName",
            "clientUri",
            "logoUri",
            "scope",
            "contacts",
            "tosUri",
            "policyUri",
            "jwksUri",
            "jwks",
            "softwareId",
            "softwareVersion",
            "softwareStatement"
        ), introspection.getBeanProperties().stream().map(BeanProperty::getName).toList());

        ClientMetadata metadata = introspection.instantiate(
            ALL_PROPERTIES.clientId(),
            ALL_PROPERTIES.redirectUris(),
            ALL_PROPERTIES.tokenEndpointAuthMethod(),
            ALL_PROPERTIES.tokenEndpointAuthMethodsSupported(),
            ALL_PROPERTIES.tokenEndpointAuthSigningAlg(),
            ALL_PROPERTIES.tokenEndpointAuthSigningAlgValuesSupported(),
            ALL_PROPERTIES.grantTypes(),
            ALL_PROPERTIES.responseTypes(),
            ALL_PROPERTIES.clientName(),
            ALL_PROPERTIES.clientUri(),
            ALL_PROPERTIES.logoUri(),
            ALL_PROPERTIES.scope(),
            ALL_PROPERTIES.contacts(),
            ALL_PROPERTIES.tosUri(),
            ALL_PROPERTIES.policyUri(),
            ALL_PROPERTIES.jwksUri(),
            ALL_PROPERTIES.jwks(),
            ALL_PROPERTIES.softwareId(),
            ALL_PROPERTIES.softwareVersion(),
            ALL_PROPERTIES.softwareStatement());
        assertEquals(ALL_PROPERTIES, metadata);
    }

    @Test
    void builderSetsEveryProperty() {
        ClientMetadata built = ClientMetadata.builder()
            .clientId(ALL_PROPERTIES.clientId())
            .redirectUris(ALL_PROPERTIES.redirectUris())
            .tokenEndpointAuthMethod(ALL_PROPERTIES.tokenEndpointAuthMethod())
            .tokenEndpointAuthMethodsSupported(ALL_PROPERTIES.tokenEndpointAuthMethodsSupported())
            .tokenEndpointAuthSigningAlg(ALL_PROPERTIES.tokenEndpointAuthSigningAlg())
            .tokenEndpointAuthSigningAlgValuesSupported(ALL_PROPERTIES.tokenEndpointAuthSigningAlgValuesSupported())
            .grantTypes(ALL_PROPERTIES.grantTypes())
            .responseTypes(ALL_PROPERTIES.responseTypes())
            .clientName(ALL_PROPERTIES.clientName())
            .clientUri(ALL_PROPERTIES.clientUri())
            .logoUri(ALL_PROPERTIES.logoUri())
            .scope(ALL_PROPERTIES.scope())
            .contacts(ALL_PROPERTIES.contacts())
            .tosUri(ALL_PROPERTIES.tosUri())
            .policyUri(ALL_PROPERTIES.policyUri())
            .jwksUri(ALL_PROPERTIES.jwksUri())
            .jwks(ALL_PROPERTIES.jwks())
            .softwareId(ALL_PROPERTIES.softwareId())
            .softwareVersion(ALL_PROPERTIES.softwareVersion())
            .softwareStatement(ALL_PROPERTIES.softwareStatement())
            .build();
        assertEquals(ALL_PROPERTIES, built);
    }

    @Test
    void builderLeavesUnsetPropertiesNull() {
        assertEquals(new ClientMetadata(null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null),
            ClientMetadata.builder().build());
    }

    @Test
    void isSerdeable(SerdeIntrospections serdeIntrospections) {
        Argument<ClientMetadata> type = Argument.of(ClientMetadata.class);

        assertDoesNotThrow(() -> serdeIntrospections.getSerializableIntrospection(type));
        assertDoesNotThrow(() -> serdeIntrospections.getDeserializableIntrospection(type));
    }

    @Test
    void serializesAllPropertiesWithTheNamesOfRfc7591(JsonMapper jsonMapper) throws IOException, JSONException {
        JSONAssert.assertEquals(ALL_PROPERTIES_JSON, jsonMapper.writeValueAsString(ALL_PROPERTIES), true);
    }

    @Test
    void serializationOmitsAbsentProperties(JsonMapper jsonMapper) throws IOException, JSONException {
        ClientMetadata metadata = ClientMetadata.builder()
            .redirectUris(List.of("https://client.example.org/callback"))
            .clientName("My Example Client")
            .build();

        String expected = """
            {
              "redirect_uris": ["https://client.example.org/callback"],
              "client_name": "My Example Client"
            }
            """;
        JSONAssert.assertEquals(expected, jsonMapper.writeValueAsString(metadata), true);
    }

    @Test
    void nullElementsAreKept(JsonMapper jsonMapper) throws IOException {
        ClientMetadata metadata = jsonMapper.readValue("{\"redirect_uris\":[null],\"jwks\":{\"keys\":null}}", ClientMetadata.class);
        assertEquals(Collections.singletonList(null), metadata.redirectUris());
        assertEquals(Collections.singletonMap("keys", null), metadata.jwks());
    }

    @ParameterizedTest
    @ValueSource(strings = {"NON_EMPTY", "ALWAYS"})
    void publishesOnlyPresentPropertiesIncludingEmptyArrays(String inclusion) throws IOException, JSONException {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.serde.serialization.inclusion", inclusion))) {
            JsonMapper mapper = context.getBean(JsonMapper.class);
            ClientMetadata metadata = ClientMetadata.builder()
                .clientId("https://client.example.org/client.json")
                .grantTypes(List.of())
                .build();

            String json = mapper.writeValueAsString(metadata);
            JSONAssert.assertEquals("""
                {"client_id":"https://client.example.org/client.json","grant_types":[]}
                """, json, true);
            assertEquals(metadata, mapper.readValue(json, ClientMetadata.class));
        }
    }

    @Test
    void roundTripsAllProperties(JsonMapper jsonMapper) throws IOException {
        assertEquals(ALL_PROPERTIES, jsonMapper.readValue(jsonMapper.writeValueAsString(ALL_PROPERTIES), ClientMetadata.class));
    }

    @Test
    void deserializesAllProperties(JsonMapper jsonMapper) throws IOException {
        assertEquals(ALL_PROPERTIES, jsonMapper.readValue(ALL_PROPERTIES_JSON, ClientMetadata.class));
    }

    @Test
    void deserializationLeavesAbsentPropertiesNullAndIgnoresUnknownOnes(JsonMapper jsonMapper) throws IOException {
        String json = """
            {
              "redirect_uris": ["https://client.example.org/callback"],
              "client_name": "My Example Client",
              "client_name#ja-Jpan-JP": "クライアント名",
              "example_extension_parameter": "example_value"
            }
            """;

        ClientMetadata metadata = jsonMapper.readValue(json, ClientMetadata.class);

        assertEquals(List.of("https://client.example.org/callback"), metadata.redirectUris());
        assertEquals("My Example Client", metadata.clientName());
        assertNull(metadata.clientId());
        assertNull(metadata.tokenEndpointAuthMethod());
        assertNull(metadata.tokenEndpointAuthMethodsSupported());
        assertNull(metadata.tokenEndpointAuthSigningAlg());
        assertNull(metadata.tokenEndpointAuthSigningAlgValuesSupported());
        assertNull(metadata.grantTypes());
        assertNull(metadata.responseTypes());
        assertNull(metadata.clientUri());
        assertNull(metadata.logoUri());
        assertNull(metadata.scope());
        assertNull(metadata.contacts());
        assertNull(metadata.tosUri());
        assertNull(metadata.policyUri());
        assertNull(metadata.jwksUri());
        assertNull(metadata.jwks());
        assertNull(metadata.softwareId());
        assertNull(metadata.softwareVersion());
        assertNull(metadata.softwareStatement());
    }
}
