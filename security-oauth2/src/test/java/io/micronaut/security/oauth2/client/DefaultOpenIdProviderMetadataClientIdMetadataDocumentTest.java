package io.micronaut.security.oauth2.client;

import io.micronaut.json.JsonMapper;
import io.micronaut.json.tree.JsonNode;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(startApplication = false)
class DefaultOpenIdProviderMetadataClientIdMetadataDocumentTest {

    private static final String KEY = "client_id_metadata_document_supported";

    @Test
    void deserializesTrue(JsonMapper jsonMapper) throws IOException {
        DefaultOpenIdProviderMetadata metadata = read(jsonMapper, "{\"issuer\":\"https://as.example.com\",\"" + KEY + "\":true}");

        assertEquals(Boolean.TRUE, metadata.getClientIdMetadataDocumentSupported());
    }

    @Test
    void deserializesFalse(JsonMapper jsonMapper) throws IOException {
        DefaultOpenIdProviderMetadata metadata = read(jsonMapper, "{\"issuer\":\"https://as.example.com\",\"" + KEY + "\":false}");

        assertEquals(Boolean.FALSE, metadata.getClientIdMetadataDocumentSupported());
    }

    @Test
    void absentValueIsNullNotFalse(JsonMapper jsonMapper) throws IOException {
        DefaultOpenIdProviderMetadata metadata = read(jsonMapper, "{\"issuer\":\"https://as.example.com\"}");

        assertNull(metadata.getClientIdMetadataDocumentSupported());
    }

    @Test
    void deserializesExplicitNullAsNull(JsonMapper jsonMapper) throws IOException {
        DefaultOpenIdProviderMetadata metadata = read(jsonMapper, "{\"issuer\":\"https://as.example.com\",\"" + KEY + "\":null}");

        assertNull(metadata.getClientIdMetadataDocumentSupported());
    }

    @Test
    void serializesWithSnakeCaseKey(JsonMapper jsonMapper) throws IOException {
        DefaultOpenIdProviderMetadata metadata = builder().clientIdMetadataDocumentSupported(Boolean.TRUE).build();

        JsonNode json = jsonMapper.writeValueToTree(metadata);

        assertTrue(json.get(KEY).getBooleanValue());
        assertNull(json.get("clientIdMetadataDocumentSupported"));
    }

    @Test
    void serializationOmitsNullValue(JsonMapper jsonMapper) throws IOException {
        DefaultOpenIdProviderMetadata metadata = builder().build();

        JsonNode json = jsonMapper.writeValueToTree(metadata);

        assertNull(json.get(KEY));
        assertEquals("https://as.example.com/authorize", json.get("authorization_endpoint").getStringValue());
    }

    @Test
    void builderSetsTrue() {
        assertEquals(Boolean.TRUE, builder().clientIdMetadataDocumentSupported(Boolean.TRUE).build().getClientIdMetadataDocumentSupported());
    }

    @Test
    void builderSetsFalse() {
        assertEquals(Boolean.FALSE, builder().clientIdMetadataDocumentSupported(Boolean.FALSE).build().getClientIdMetadataDocumentSupported());
    }

    @Test
    void builderLeavesNullWhenNotCalled() {
        assertNull(builder().build().getClientIdMetadataDocumentSupported());
    }

    @Test
    void equalsAndHashCodeTakeTheValueIntoAccount() {
        DefaultOpenIdProviderMetadata unset = builder().build();
        DefaultOpenIdProviderMetadata supported = builder().clientIdMetadataDocumentSupported(Boolean.TRUE).build();
        DefaultOpenIdProviderMetadata otherSupported = builder().clientIdMetadataDocumentSupported(Boolean.TRUE).build();
        DefaultOpenIdProviderMetadata unsupported = builder().clientIdMetadataDocumentSupported(Boolean.FALSE).build();

        assertNotEquals(unset, supported);
        assertNotEquals(supported, unset);
        assertNotEquals(supported, unsupported);

        assertEquals(supported, otherSupported);
        assertEquals(supported.hashCode(), otherSupported.hashCode());
        assertEquals(unset, builder().build());
        assertEquals(unset.hashCode(), builder().build().hashCode());
    }

    @Test
    void interfaceDefaultIsNullForImplementationsThatDoNotOverrideIt() {
        // A proxy stands in for an implementation written before the method existed. invokeDefault throws if the
        // getter loses its default body, so the test fails instead of passing on a null from an abstract method.
        OpenIdProviderMetadata metadata = (OpenIdProviderMetadata) Proxy.newProxyInstance(
            OpenIdProviderMetadata.class.getClassLoader(),
            new Class<?>[]{OpenIdProviderMetadata.class},
            InvocationHandler::invokeDefault);

        assertNull(metadata.getClientIdMetadataDocumentSupported());
    }

    private static DefaultOpenIdProviderMetadata read(JsonMapper jsonMapper, String json) throws IOException {
        return jsonMapper.readValue(json, DefaultOpenIdProviderMetadata.class);
    }

    private static DefaultOpenIdProviderMetadata.Builder builder() {
        return DefaultOpenIdProviderMetadata.builder("cimd")
            .authorizationEndpoint("https://as.example.com/authorize");
    }
}
