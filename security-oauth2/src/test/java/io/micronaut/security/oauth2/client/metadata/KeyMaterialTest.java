package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.json.JsonMapper;
import io.micronaut.json.tree.JsonNode;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(startApplication = false)
class KeyMaterialTest {

    private static JsonNode json(JsonMapper jsonMapper, String properties) throws IOException {
        return jsonMapper.readValue("{" + properties + "}", JsonNode.class);
    }

    private static ClientMetadata metadata(JsonMapper jsonMapper, String properties) throws IOException {
        return jsonMapper.readValue("{" + properties + "}", ClientMetadata.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"d\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"EC\",\"d\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"OKP\",\"d\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"p\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"q\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"dp\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"dq\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"qi\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"oth\":[]}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"d\":null}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"x\",\"priv\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"AKP\",\"priv\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"k\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"n\":\"x\"},{\"kty\":\"EC\",\"d\":\"x\"}]}"
    })
    void findsPrivateKeyMaterial(String properties, JsonMapper jsonMapper) throws IOException {
        assertTrue(KeyMaterial.hasPrivateKey(json(jsonMapper, properties)));
        assertTrue(KeyMaterial.hasPrivateKey(metadata(jsonMapper, properties)));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "",
        "\"jwks\":null",
        "\"jwks\":{}",
        "\"jwks\":{\"keys\":null}",
        "\"jwks\":{\"keys\":[]}",
        "\"jwks\":{\"keys\":[null,1,\"d\"]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"e\":\"AQAB\",\"n\":\"x\",\"kid\":\"d\",\"use\":\"sig\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"x\",\"y\":\"y\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"n\":\"x\",\"e\":\"AQAB\",\"x5c\":[\"x\"],\"x5t#S256\":\"x\",\"key_ops\":[\"verify\"],\"ext\":true,\"iat\":1,\"revoked\":{}}]}",
        "\"jwks\":{\"d\":\"x\"}",
        "\"extension\":{\"keys\":[{\"d\":\"x\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"D\":\"x\"}]}"
    })
    void findsNoPrivateKeyMaterial(String properties, JsonMapper jsonMapper) throws IOException {
        assertFalse(KeyMaterial.hasPrivateKey(json(jsonMapper, properties)));
        assertFalse(KeyMaterial.hasPrivateKey(metadata(jsonMapper, properties)));
    }

    @Test
    void findsPrivateKeyMaterialInTheMetadataOnly() {
        assertTrue(KeyMaterial.hasPrivateKey(ClientMetadata.builder().jwks(Map.of("keys", List.of(Map.of("kty", "EC"), Map.of("d", "x")))).build()));
        assertFalse(KeyMaterial.hasPrivateKey(ClientMetadata.builder().jwks(Map.of("keys", "d")).build()));
        assertFalse(KeyMaterial.hasPrivateKey(ClientMetadata.builder().jwks(Collections.singletonMap("keys", null)).build()));
    }

    /**
     * A reader which takes another one of the values of a repeated property for the document than for the metadata does
     * not get private key material past the check.
     */
    @Test
    void theDocumentAndTheMetadataAreBothChecked(JsonMapper jsonMapper) throws IOException {
        String clientId = "https://example.org/client-metadata";
        String publicKey = "\"client_id\":\"" + clientId + "\",\"jwks\":{\"keys\":[{\"kty\":\"EC\"}]}";
        String privateKey = "\"client_id\":\"" + clientId + "\",\"jwks\":{\"keys\":[{\"kty\":\"EC\",\"d\":\"x\"}]}";
        assertEquals(metadata(jsonMapper, publicKey), SharedSecretsTest.fetch(clientId, json(jsonMapper, publicKey), metadata(jsonMapper, publicKey)));
        for (InvalidClientMetadataException e : List.of(
            assertThrows(InvalidClientMetadataException.class, () -> SharedSecretsTest.fetch(clientId, json(jsonMapper, publicKey), metadata(jsonMapper, privateKey))),
            assertThrows(InvalidClientMetadataException.class, () -> SharedSecretsTest.fetch(clientId, json(jsonMapper, privateKey), metadata(jsonMapper, publicKey))))) {
            assertEquals(InvalidClientMetadataException.Reason.PRIVATE_KEY, e.getReason());
        }
    }

    /**
     * RFC 7591, Section 2.2: a language-tagged variant is checked like the property, although only human-readable values
     * have them. The metadata drops it.
     */
    @Test
    void findsPrivateKeyMaterialInALanguageTaggedVariant(JsonMapper jsonMapper) throws IOException {
        String properties = "\"jwks#fr\":{\"keys\":[{\"kty\":\"EC\",\"d\":\"x\"}]}";
        assertTrue(KeyMaterial.hasPrivateKey(json(jsonMapper, properties)));
        assertFalse(KeyMaterial.hasPrivateKey(metadata(jsonMapper, properties)));
        assertTrue(KeyMaterial.hasPrivateKey(json(jsonMapper, "\"jwks\":{\"keys\":[{\"kty\":\"EC\"}]}," + properties)));
        assertFalse(KeyMaterial.hasPrivateKey(json(jsonMapper, "\"jwks#fr\":{\"keys\":[{\"kty\":\"EC\"}]},\"jwks#de\":null,\"jwksx\":{\"keys\":[{\"d\":\"x\"}]}")));
    }

    @Test
    void findsBothKeySources(JsonMapper jsonMapper) throws IOException {
        String both = "\"jwks\":{\"keys\":[]},\"jwks_uri\":\"https://example.org/jwks\"";
        for (String properties : List.of(both, "\"jwks\":null,\"jwks_uri\":\"https://example.org/jwks\"",
            "\"jwks\":{\"keys\":[]},\"jwks_uri\":null", "\"jwks\":null,\"jwks_uri\":null")) {
            assertTrue(KeyMaterial.hasBothKeySources(json(jsonMapper, properties), metadata(jsonMapper, properties)), properties);
        }
        for (String properties : List.of("", "\"jwks\":{\"keys\":[]}", "\"jwks_uri\":\"https://example.org/jwks\"",
            "\"jwks\":null", "\"jwks_uri\":null")) {
            assertFalse(KeyMaterial.hasBothKeySources(json(jsonMapper, properties), metadata(jsonMapper, properties)), properties);
        }
        // a reader which disagrees with the tree
        ClientMetadata metadataWithBoth = ClientMetadata.builder().jwks(Map.of()).jwksUri("https://example.org/jwks").build();
        assertTrue(KeyMaterial.hasBothKeySources(json(jsonMapper, ""), metadataWithBoth));
        assertTrue(KeyMaterial.hasBothKeySources(json(jsonMapper, both), ClientMetadata.builder().build()));
    }
}
