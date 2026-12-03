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
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(startApplication = false)
class ResourceAuthorizationRequestTest {

    // Example values of RFC 8707 Section 2.1
    private static final String CLIENT_ID = "s6BhdRkqt3";
    private static final String CALENDAR = "https://cal.example.com/";
    private static final String CONTACTS = "https://contacts.example.com/";

    @Inject
    JsonMapper jsonMapper;

    @Inject
    SerdeIntrospections serdeIntrospections;

    @Test
    void isIntrospected() {
        BeanIntrospection<ResourceAuthorizationRequest> introspection = assertDoesNotThrow(() -> BeanIntrospection.getIntrospection(ResourceAuthorizationRequest.class));

        assertEquals(6, introspection.getBeanProperties().size());
        assertTrue(introspection.getProperty("responseType").isPresent());
        assertTrue(introspection.getProperty("clientId").isPresent());
        assertTrue(introspection.getProperty("redirectUri").isPresent());
        assertTrue(introspection.getProperty("scope").isPresent());
        assertTrue(introspection.getProperty("state").isPresent());
        assertTrue(introspection.getProperty("resource").isPresent());
    }

    @Test
    void isSerializable() {
        assertDoesNotThrow(() -> serdeIntrospections.getSerializableIntrospection(Argument.of(ResourceAuthorizationRequest.class)));
    }

    @Test
    void isDeserializable() {
        assertDoesNotThrow(() -> serdeIntrospections.getDeserializableIntrospection(Argument.of(ResourceAuthorizationRequest.class)));
    }

    @Test
    void isAGenericAuthorizationRequest() {
        GenericAuthorizationRequest request = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .resource(CALENDAR)
            .build();

        assertInstanceOf(ResourceAuthorizationRequest.class, request);
    }

    @Test
    void serializesWithSnakeCase() throws IOException {
        ResourceAuthorizationRequest request = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .redirectUri("https://client.example.org/cb")
            .scope("calendar contacts")
            .state("tNwzQ87pC6llebpmac_IDeeq-mCR2wLDYljHUZUAWuI")
            .resource(CALENDAR)
            .resource(CONTACTS)
            .build();

        JsonNode json = jsonMapper.writeValueToTree(request);

        assertTrue(json.isObject());
        assertEquals(6, json.size());
        assertEquals("code", json.get("response_type").getStringValue());
        assertEquals(CLIENT_ID, json.get("client_id").getStringValue());
        assertEquals("https://client.example.org/cb", json.get("redirect_uri").getStringValue());
        assertEquals("calendar contacts", json.get("scope").getStringValue());
        assertEquals("tNwzQ87pC6llebpmac_IDeeq-mCR2wLDYljHUZUAWuI", json.get("state").getStringValue());
        JsonNode resource = json.get("resource");
        assertTrue(resource.isArray());
        assertEquals(2, resource.size());
        assertEquals(CALENDAR, resource.get(0).getStringValue());
        assertEquals(CONTACTS, resource.get(1).getStringValue());
    }

    @Test
    void omitsUnsetOptionalParameters() throws IOException {
        ResourceAuthorizationRequest request = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .resource(CALENDAR)
            .build();

        JsonNode json = jsonMapper.writeValueToTree(request);

        assertEquals(3, json.size());
        assertEquals("code", json.get("response_type").getStringValue());
        assertEquals(CLIENT_ID, json.get("client_id").getStringValue());
        assertEquals(CALENDAR, json.get("resource").get(0).getStringValue());
        assertNull(json.get("redirect_uri"));
        assertNull(json.get("scope"));
        assertNull(json.get("state"));
    }

    @Test
    void deserializesFromSnakeCase() throws IOException {
        String body = "{\"response_type\":\"code\",\"client_id\":\"" + CLIENT_ID + "\",\"redirect_uri\":\"https://client.example.org/cb\",\"scope\":\"calendar contacts\",\"state\":\"xyz\",\"resource\":[\"" + CALENDAR + "\",\"" + CONTACTS + "\"]}";

        ResourceAuthorizationRequest request = jsonMapper.readValue(body, ResourceAuthorizationRequest.class);

        assertEquals("code", request.getResponseType());
        assertEquals(CLIENT_ID, request.getClientId());
        assertEquals("https://client.example.org/cb", request.getRedirectUri());
        assertEquals("calendar contacts", request.getScope());
        assertEquals("xyz", request.getState());
        assertEquals(List.of(CALENDAR, CONTACTS), request.getResource());
    }

    @Test
    void builderAddsResources() {
        ResourceAuthorizationRequest request = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .resource(CALENDAR)
            .resources(List.of(CONTACTS, "https://api.example.com/v1"))
            .build();

        assertEquals(List.of(CALENDAR, CONTACTS, "https://api.example.com/v1"), request.getResource());
    }

    @Test
    void resourceMayIncludeAQueryComponent() {
        ResourceAuthorizationRequest request = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .resource("https://api.example.com/?tenant=acme")
            .build();

        assertEquals(List.of("https://api.example.com/?tenant=acme"), request.getResource());
    }

    @Test
    void resourceListIsImmutable() {
        List<String> resources = new ArrayList<>(List.of(CALENDAR));
        ResourceAuthorizationRequest request = new ResourceAuthorizationRequest("code", CLIENT_ID, null, null, null, resources);

        resources.add(CONTACTS);

        assertEquals(List.of(CALENDAR), request.getResource());
        assertThrows(UnsupportedOperationException.class, () -> request.getResource().add(CONTACTS));
    }

    @Test
    void builderRequiresAResource() {
        ResourceAuthorizationRequest.Builder builder = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID);

        assertThrows(IllegalArgumentException.class, builder::build);
    }

    @Test
    void builderRejectsNullResource() {
        ResourceAuthorizationRequest.Builder builder = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .resource(null);

        assertThrows(NullPointerException.class, builder::build);
    }

    @Test
    void builderRejectsRelativeResource() {
        ResourceAuthorizationRequest.Builder builder = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .resource("/calendar");

        assertThrows(IllegalArgumentException.class, builder::build);
    }

    @Test
    void builderRejectsResourceWithFragment() {
        ResourceAuthorizationRequest.Builder builder = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .resource("https://cal.example.com/#events");

        assertThrows(IllegalArgumentException.class, builder::build);
    }

    @Test
    void builderRejectsMalformedResource() {
        ResourceAuthorizationRequest.Builder builder = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .resource("https://cal example.com/");

        assertThrows(IllegalArgumentException.class, builder::build);
    }

    @Test
    void builderRequiresClientId() {
        ResourceAuthorizationRequest.Builder builder = ResourceAuthorizationRequest.builder()
            .resource(CALENDAR);

        assertThrows(NullPointerException.class, builder::build);
    }

    @Test
    void builderRequiresResponseType() {
        ResourceAuthorizationRequest.Builder builder = ResourceAuthorizationRequest.builder()
            .clientId(CLIENT_ID)
            .resource(CALENDAR)
            .responseType(null);

        assertThrows(NullPointerException.class, builder::build);
    }
}
