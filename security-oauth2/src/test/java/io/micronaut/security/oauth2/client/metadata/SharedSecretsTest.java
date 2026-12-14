package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.BeanContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.http.client.netty.DefaultHttpClient;
import io.micronaut.json.JsonMapper;
import io.micronaut.json.tree.JsonNode;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.FieldSource;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@MicronautTest(startApplication = false)
class SharedSecretsTest {

    static final List<String> FORBIDDEN = List.of(
        "\"token_endpoint_auth_method\":\"client_secret_basic\"",
        "\"token_endpoint_auth_method\":\"client_secret_post\"",
        "\"token_endpoint_auth_method\":\"client_secret_jwt\"",
        "\"token_endpoint_auth_method\":\"client_secret_hmac\"",
        "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"]",
        "\"token_endpoint_auth_methods_supported\":[\"none\",\"client_secret_jwt\"]",
        "\"token_endpoint_auth_method\":\"none\",\"token_endpoint_auth_methods_supported\":[\"client_secret_post\",\"none\"]",
        "\"client_secret\":\"fixture\"",
        "\"client_secret\":\"\"",
        "\"client_secret\":null",
        "\"client_secret\":1",
        "\"client_secret\":{}",
        "\"client\\u005fsecret\":\"fixture\"",
        "\"client_secret\":\"fixture\",\"client_secret\":null",
        "\"client_secret_expires_at\":0",
        "\"client_secret_expires_at\":null",
        "\"token_endpoint_auth_method\":\"none\",\"client_secret\":\"fixture\"",
        "\"jwks\":{\"keys\":[{\"kty\":\"oct\",\"k\":\"fixture\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"EC\"},{\"kty\":\"oct\"}]}",
        "\"jwks\":{\"keys\":[],\"keys\":[{\"kty\":\"oct\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"kty\":\"oct\"}]}",
        // language-tagged variants (RFC 7591, Section 2.2) are checked like the property
        "\"client_secret#fr\":\"fixture\"",
        "\"client_secret#\":\"fixture\"",
        "\"client_secret_expires_at#fr\":0",
        "\"token_endpoint_auth_method#fr\":\"client_secret_basic\"",
        "\"token_endpoint_auth_methods_supported#fr\":[\"none\",\"client_secret_post\"]",
        "\"jwks#fr\":{\"keys\":[{\"kty\":\"oct\"}]}",
        "\"token_endpoint_auth_method\":\"none\",\"token_endpoint_auth_method#fr\":\"client_secret_jwt\""
    );

    static final List<String> ALLOWED = List.of(
        "",
        "\"token_endpoint_auth_method\":\"none\"",
        "\"token_endpoint_auth_method\":\"private_key_jwt\"",
        "\"token_endpoint_auth_method\":\"tls_client_auth\"",
        "\"token_endpoint_auth_method\":\"self_signed_tls_client_auth\"",
        "\"token_endpoint_auth_method\":\"example_unknown_method\"",
        "\"token_endpoint_auth_method\":\"CLIENT_SECRET_BASIC\"",
        "\"token_endpoint_auth_method\":\"\"",
        "\"token_endpoint_auth_methods_supported\":[]",
        "\"token_endpoint_auth_methods_supported\":[\"none\",\"private_key_jwt\"]",
        "\"client_secrets\":\"fixture\"",
        "\"extension\":{\"client_secret\":\"fixture\"}",
        "\"client_name\":\"client_secret\"",
        "\"client_name#fr\":\"client_secret\",\"tos_uri#fr\":\"https://example.org/fr/tos\"",
        "\"client_secretary\":\"fixture\",\"jwksfr\":{\"keys\":[{\"kty\":\"oct\"}]}",
        "\"token_endpoint_auth_method#fr\":\"private_key_jwt\",\"jwks#fr\":{\"keys\":[{\"kty\":\"EC\"}]}",
        "\"jwks\":null",
        "\"jwks\":{\"keys\":[]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"use\":\"oct\"},{\"kty\":\"EC\"}]}",
        "\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"use\":\"oct\",\"alg\":\"oct\"}]}"
    );

    /**
     * Not shared secrets, but not JWK Sets either, which {@link ClientMetadataTypes} rejects.
     */
    static final List<String> MALFORMED_JWK_SETS = List.of(
        "\"jwks\":{}",
        "\"jwks\":{\"keys\":null}",
        "\"jwks\":{\"keys\":\"oct\"}",
        "\"jwks\":{\"keys\":[null,1,\"oct\",{},{\"kty\":null},{\"kty\":1}]}",
        "\"jwks\":{\"kty\":\"oct\"}"
    );

    private static JsonNode json(JsonMapper jsonMapper, String properties) throws IOException {
        return jsonMapper.readValue("{" + properties + "}", JsonNode.class);
    }

    @ParameterizedTest
    @FieldSource("FORBIDDEN")
    void findsSharedSecretsInTheDocument(String properties, JsonMapper jsonMapper) throws IOException {
        assertTrue(SharedSecrets.isPresent(json(jsonMapper, properties)));
    }

    @ParameterizedTest
    @FieldSource({"ALLOWED", "MALFORMED_JWK_SETS"})
    void findsNoSharedSecrets(String properties, JsonMapper jsonMapper) throws IOException {
        assertFalse(SharedSecrets.isPresent(json(jsonMapper, properties)));
        assertFalse(SharedSecrets.isPresent(jsonMapper.readValue("{" + properties + "}", ClientMetadata.class)));
    }

    /**
     * Without {@link ClientMetadataTypes}, it finds nothing but does not fail either.
     */
    @Test
    void toleratesOtherTypes(JsonMapper jsonMapper) throws IOException {
        assertFalse(SharedSecrets.isPresent(json(jsonMapper, "\"token_endpoint_auth_methods_supported\":{},\"jwks\":[],\"token_endpoint_auth_method\":1")));
    }

    @Test
    void findsSharedSecretsInTheMetadata() {
        assertTrue(SharedSecrets.isPresent(ClientMetadata.builder().tokenEndpointAuthMethod("client_secret_basic").build()));
        assertTrue(SharedSecrets.isPresent(ClientMetadata.builder().tokenEndpointAuthMethodsSupported(List.of("none", "client_secret_jwt")).build()));
        assertFalse(SharedSecrets.isPresent(ClientMetadata.builder().tokenEndpointAuthMethodsSupported(Arrays.asList("none", null, "private_key_jwt")).build()));
        assertTrue(SharedSecrets.isPresent(ClientMetadata.builder().jwks(Map.of("keys", List.of(Map.of("kty", "EC"), Map.of("kty", "oct")))).build()));
        assertTrue(SharedSecrets.isPresent(ClientMetadata.builder().tokenEndpointAuthMethodsSupported(List.of("none", "client_secret_post")).build()));
        assertFalse(SharedSecrets.isPresent(ClientMetadata.builder().tokenEndpointAuthMethodsSupported(List.of("none", "private_key_jwt")).build()));
        assertFalse(SharedSecrets.isPresent(ClientMetadata.builder().tokenEndpointAuthMethodsSupported(Collections.singletonList(null)).build()));
        assertFalse(SharedSecrets.isPresent(ClientMetadata.builder().build()));
    }

    /**
     * A reader which takes the first value of a repeated property for the document and the last one for the metadata, or the
     * other way round, does not get a shared secret past the check.
     */
    @Test
    void theDocumentAndTheMetadataAreBothChecked(JsonMapper jsonMapper) throws IOException {
        String clientId = "https://example.org/client-metadata";
        JsonNode cleanJson = json(jsonMapper, "\"client_id\":\"" + clientId + "\"");
        JsonNode secretJson = json(jsonMapper, "\"client_id\":\"" + clientId + "\",\"token_endpoint_auth_method\":\"client_secret_basic\"");
        ClientMetadata clean = ClientMetadata.builder().clientId(clientId).tokenEndpointAuthMethod("none").build();
        ClientMetadata method = ClientMetadata.builder().clientId(clientId).tokenEndpointAuthMethod("client_secret_basic").build();
        ClientMetadata methods = ClientMetadata.builder().clientId(clientId).tokenEndpointAuthMethodsSupported(List.of("client_secret_post")).build();
        ClientMetadata key = ClientMetadata.builder().clientId(clientId).jwks(Map.of("keys", List.of(Map.of("kty", "oct")))).build();

        assertEquals(clean, fetch(clientId, cleanJson, clean));
        for (ClientMetadata metadata : List.of(method, methods, key)) {
            assertEquals(Reason.SHARED_SECRET, assertThrows(InvalidClientMetadataException.class, () -> fetch(clientId, cleanJson, metadata)).getReason());
        }
        assertEquals(Reason.SHARED_SECRET, assertThrows(InvalidClientMetadataException.class, () -> fetch(clientId, secretJson, clean)).getReason());
    }

    static ClientMetadata fetch(String clientId, JsonNode json, ClientMetadata metadata) throws IOException {
        return fetch(clientId, json, metadata, null);
    }

    /**
     * @param metadata What the JSON mapper reads the metadata as
     * @param error What the JSON mapper throws instead, if not {@code null}
     */
    static ClientMetadata fetch(String clientId, JsonNode json, @Nullable ClientMetadata metadata, @Nullable Exception error) throws IOException {
        JsonMapper jsonMapper = mock(JsonMapper.class);
        when(jsonMapper.readValue(any(byte[].class), eq(JsonNode.class))).thenReturn(json);
        if (error == null) {
            when(jsonMapper.readValue(any(byte[].class), eq(ClientMetadata.class))).thenReturn(metadata);
        } else {
            when(jsonMapper.readValue(any(byte[].class), eq(ClientMetadata.class))).thenThrow(error);
        }
        BeanContext beanContext = mock(BeanContext.class);
        when(beanContext.createBean(eq(HttpClient.class), any(LoadBalancer.class), any(HttpClientConfiguration.class))).thenAnswer(invocation -> {
            DefaultHttpClient client = mock(DefaultHttpClient.class);
            when(client.getConfiguration()).thenReturn(invocation.getArgument(2));
            when(client.exchange(any(HttpRequest.class), eq(byte[].class))).thenReturn(Mono.just(
                HttpResponse.ok("{}".getBytes(StandardCharsets.UTF_8)).contentType(MediaType.APPLICATION_JSON_TYPE)));
            return client;
        });
        return Mono.from(new DefaultReactiveClientMetadataHttpClient(beanContext, new DefaultHttpClientConfiguration(),
            ClientMetadataHttpClientConfigurationPropertiesTest.configuration(false, false, false), jsonMapper, new DefaultClientMetadataSsl(), ClientMetadataConnectionGuardTest.guard()).clientMetadata(clientId)).block();
    }
}
