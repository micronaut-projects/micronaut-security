package io.micronaut.security.oauth2.endpoint.authorization.request;

import io.micronaut.core.beans.BeanIntrospection;
import io.micronaut.core.type.Argument;
import io.micronaut.json.JsonMapper;
import io.micronaut.json.tree.JsonNode;
import io.micronaut.serde.SerdeIntrospections;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(startApplication = false)
class GenericAuthorizationRequestTest {

    @Inject
    JsonMapper jsonMapper;

    @Inject
    SerdeIntrospections serdeIntrospections;

    @Test
    void isIntrospected() {
        BeanIntrospection<GenericAuthorizationRequest> introspection = assertDoesNotThrow(() -> BeanIntrospection.getIntrospection(GenericAuthorizationRequest.class));

        assertEquals(5, introspection.getBeanProperties().size());
        assertTrue(introspection.getProperty("responseType").isPresent());
        assertTrue(introspection.getProperty("clientId").isPresent());
        assertTrue(introspection.getProperty("redirectUri").isPresent());
        assertTrue(introspection.getProperty("scope").isPresent());
        assertTrue(introspection.getProperty("state").isPresent());
    }

    @Test
    void isSerializable() {
        assertDoesNotThrow(() -> serdeIntrospections.getSerializableIntrospection(Argument.of(GenericAuthorizationRequest.class)));
    }

    @Test
    void isDeserializable() {
        assertDoesNotThrow(() -> serdeIntrospections.getDeserializableIntrospection(Argument.of(GenericAuthorizationRequest.class)));
    }

    @Test
    void serializesWithSnakeCase() throws IOException {
        GenericAuthorizationRequest request = GenericAuthorizationRequest.builder()
            .clientId("s6BhdRkqt3")
            .redirectUri("https://client.example.com/cb")
            .scope("openid email")
            .state("xyz")
            .build();

        JsonNode json = jsonMapper.writeValueToTree(request);

        assertTrue(json.isObject());
        assertEquals(5, json.size());
        assertEquals("code", json.get("response_type").getStringValue());
        assertEquals("s6BhdRkqt3", json.get("client_id").getStringValue());
        assertEquals("https://client.example.com/cb", json.get("redirect_uri").getStringValue());
        assertEquals("openid email", json.get("scope").getStringValue());
        assertEquals("xyz", json.get("state").getStringValue());
    }

    @Test
    void omitsUnsetOptionalParameters() throws IOException {
        GenericAuthorizationRequest request = GenericAuthorizationRequest.builder()
            .clientId("s6BhdRkqt3")
            .build();

        JsonNode json = jsonMapper.writeValueToTree(request);

        assertEquals(2, json.size());
        assertEquals("code", json.get("response_type").getStringValue());
        assertEquals("s6BhdRkqt3", json.get("client_id").getStringValue());
        assertNull(json.get("redirect_uri"));
        assertNull(json.get("scope"));
        assertNull(json.get("state"));
    }

    @Test
    void deserializesFromSnakeCase() throws IOException {
        String body = "{\"response_type\":\"code\",\"client_id\":\"s6BhdRkqt3\",\"redirect_uri\":\"https://client.example.com/cb\",\"scope\":\"openid email\",\"state\":\"xyz\"}";

        GenericAuthorizationRequest request = jsonMapper.readValue(body, GenericAuthorizationRequest.class);

        assertEquals("code", request.getResponseType());
        assertEquals("s6BhdRkqt3", request.getClientId());
        assertEquals("https://client.example.com/cb", request.getRedirectUri());
        assertEquals("openid email", request.getScope());
        assertEquals("xyz", request.getState());
    }

    @Test
    void builderRequiresClientId() {
        GenericAuthorizationRequest.Builder builder = GenericAuthorizationRequest.builder();

        assertThrows(NullPointerException.class, builder::build);
    }

    @Test
    void builderRequiresResponseType() {
        GenericAuthorizationRequest.Builder builder = GenericAuthorizationRequest.builder()
            .clientId("s6BhdRkqt3")
            .responseType(null);

        assertThrows(NullPointerException.class, builder::build);
    }
}
