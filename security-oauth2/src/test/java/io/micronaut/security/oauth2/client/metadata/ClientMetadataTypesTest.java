package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.json.JsonMapper;
import io.micronaut.json.tree.JsonNode;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(startApplication = false)
class ClientMetadataTypesTest {

    @ParameterizedTest
    @ValueSource(strings = {"client_id", "client_name", "client_uri", "logo_uri", "scope", "tos_uri",
        "policy_uri", "jwks_uri", "software_id", "software_version", "software_statement"})
    void stringPropertiesMustBeStrings(String property, JsonMapper jsonMapper) throws IOException {
        assertTypes(jsonMapper, property, List.of("\"text\"", "null"), List.of("1", "true", "[\"text\"]", "{}"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"redirect_uris", "grant_types", "response_types", "contacts"})
    void arrayPropertiesMustBeArraysOfStrings(String property, JsonMapper jsonMapper) throws IOException {
        assertTypes(jsonMapper, property, List.of("[]", "[\"a\",\"b\"]", "null"), List.of("\"text\"", "1", "{}", "[1]", "[\"a\",null]", "[\"a\",[\"b\"]]"));
    }

    @Test
    void jwksMustBeAJwkSet(JsonMapper jsonMapper) throws IOException {
        assertTypes(jsonMapper, "jwks", List.of("null", "{\"keys\":[]}", "{\"keys\":[{\"kty\":\"RSA\"}]}",
                "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\"},{\"kty\":\"example\"}],\"extension\":1}"),
            List.of("\"text\"", "1", "[]", "{}", "{\"keys\":null}", "{\"keys\":\"oct\"}", "{\"keys\":{}}", "{\"kty\":\"oct\"}",
                "{\"keys\":[null]}", "{\"keys\":[1]}", "{\"keys\":[\"oct\"]}", "{\"keys\":[[]]}", "{\"keys\":[{}]}",
                "{\"keys\":[{\"kty\":null}]}", "{\"keys\":[{\"kty\":1}]}", "{\"keys\":[{\"kty\":\"RSA\"},{}]}"));
    }

    /**
     * Every property is checked, also one added later.
     */
    @Test
    void everyPropertyIsChecked(JsonMapper jsonMapper) throws IOException {
        for (Map.Entry<String, JsonNode> entry : jsonMapper.readValue(ClientMetadataTest.ALL_PROPERTIES_JSON, JsonNode.class).entries()) {
            assertFalse(ClientMetadataTypes.areValid(jsonMapper.readValue("{\"" + entry.getKey() + "\":1}", JsonNode.class)), entry.getKey());
        }
        assertTrue(ClientMetadataTypes.areValid(jsonMapper.readValue(ClientMetadataTest.ALL_PROPERTIES_JSON, JsonNode.class)));
        assertTrue(ClientMetadataTypes.areValid(jsonMapper.readValue("{\"extension\":1}", JsonNode.class)));
        assertFalse(ClientMetadataTypes.areValid(jsonMapper.readValue("[]", JsonNode.class)));
    }

    private static void assertTypes(JsonMapper jsonMapper, String property, List<String> valid, List<String> invalid) throws IOException {
        for (String value : valid) {
            assertTrue(ClientMetadataTypes.areValid(jsonMapper.readValue("{\"" + property + "\":" + value + "}", JsonNode.class)), value);
        }
        for (String value : invalid) {
            assertFalse(ClientMetadataTypes.areValid(jsonMapper.readValue("{\"" + property + "\":" + value + "}", JsonNode.class)), value);
        }
    }

    /**
     * Section 5 of the draft: omitting both authentication properties means none, so null is not a value of either.
     */
    @Test
    void theAuthenticationMethodIsAStringWhenPresent(JsonMapper jsonMapper) throws IOException {
        assertTypes(jsonMapper, "token_endpoint_auth_method", List.of("\"none\"", "\"private_key_jwt\"", "\"\""),
            List.of("null", "1", "true", "[\"none\"]", "{}"));
    }

    @Test
    void theMethodsSupportedAreAnArrayOfStringsWhenPresent(JsonMapper jsonMapper) throws IOException {
        assertTypes(jsonMapper, "token_endpoint_auth_methods_supported", List.of("[]", "[\"none\",\"private_key_jwt\"]"),
            List.of("null", "\"client_secret_basic\"", "{}", "[[\"client_secret_basic\"]]", "[null]", "[1]"));
    }

    @Test
    void signingAlgorithmsMustBeStringsWhenPresent(JsonMapper jsonMapper) throws IOException {
        assertTypes(jsonMapper, "token_endpoint_auth_signing_alg", List.of("\"RS256\""),
            List.of("null", "1", "true", "[\"RS256\"]", "{}"));
        assertTypes(jsonMapper, "token_endpoint_auth_signing_alg_values_supported", List.of("[]", "[\"RS256\",\"ES256\"]"),
            List.of("null", "\"RS256\"", "{}", "[[\"RS256\"]]", "[null]", "[1]"));
    }

    @Test
    void theAuthenticationPropertiesMayBeOmitted(JsonMapper jsonMapper) throws IOException {
        assertTrue(ClientMetadataTypes.areValid(json(jsonMapper, "\"client_id\":\"https://example.org/client-metadata\"")));
        assertTrue(ClientMetadataTypes.areValid(json(jsonMapper, "\"token_endpoint_auth_method\":\"none\"")));
        assertTrue(ClientMetadataTypes.areValid(json(jsonMapper, "\"token_endpoint_auth_methods_supported\":[\"none\"]")));
    }

    private static JsonNode json(JsonMapper jsonMapper, String properties) throws IOException {
        return jsonMapper.readValue("{" + properties + "}", JsonNode.class);
    }
}
