package io.micronaut.security.oauth2.endpoint.authorization.request;

import io.micronaut.core.beans.BeanIntrospection;
import io.micronaut.core.type.Argument;
import io.micronaut.json.JsonMapper;
import io.micronaut.json.tree.JsonNode;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.Pkce;
import io.micronaut.serde.SerdeIntrospections;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(startApplication = false)
class CodeChallengeAuthorizationRequestTest {

    // Example values of RFC 7636 Appendix B
    private static final String CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    @Inject
    JsonMapper jsonMapper;

    @Inject
    SerdeIntrospections serdeIntrospections;

    @Test
    void isIntrospected() {
        BeanIntrospection<CodeChallengeAuthorizationRequest> introspection = assertDoesNotThrow(() -> BeanIntrospection.getIntrospection(CodeChallengeAuthorizationRequest.class));

        assertEquals(7, introspection.getBeanProperties().size());
        assertTrue(introspection.getProperty("responseType").isPresent());
        assertTrue(introspection.getProperty("clientId").isPresent());
        assertTrue(introspection.getProperty("redirectUri").isPresent());
        assertTrue(introspection.getProperty("scope").isPresent());
        assertTrue(introspection.getProperty("state").isPresent());
        assertTrue(introspection.getProperty("codeChallenge").isPresent());
        assertTrue(introspection.getProperty("codeChallengeMethod").isPresent());
    }

    @Test
    void isSerializable() {
        assertDoesNotThrow(() -> serdeIntrospections.getSerializableIntrospection(Argument.of(CodeChallengeAuthorizationRequest.class)));
    }

    @Test
    void isDeserializable() {
        assertDoesNotThrow(() -> serdeIntrospections.getDeserializableIntrospection(Argument.of(CodeChallengeAuthorizationRequest.class)));
    }

    @Test
    void isAGenericAuthorizationRequest() {
        GenericAuthorizationRequest request = CodeChallengeAuthorizationRequest.builder()
            .clientId("s6BhdRkqt3")
            .codeChallenge(CODE_CHALLENGE)
            .build();

        assertInstanceOf(CodeChallengeAuthorizationRequest.class, request);
    }

    @Test
    void serializesWithSnakeCase() throws IOException {
        CodeChallengeAuthorizationRequest request = CodeChallengeAuthorizationRequest.builder()
            .clientId("s6BhdRkqt3")
            .redirectUri("https://client.example.com/cb")
            .scope("openid email")
            .state("xyz")
            .codeChallenge(CODE_CHALLENGE)
            .codeChallengeMethod("S256")
            .build();

        JsonNode json = jsonMapper.writeValueToTree(request);

        assertTrue(json.isObject());
        assertEquals(7, json.size());
        assertEquals("code", json.get("response_type").getStringValue());
        assertEquals("s6BhdRkqt3", json.get("client_id").getStringValue());
        assertEquals("https://client.example.com/cb", json.get("redirect_uri").getStringValue());
        assertEquals("openid email", json.get("scope").getStringValue());
        assertEquals("xyz", json.get("state").getStringValue());
        assertEquals(CODE_CHALLENGE, json.get("code_challenge").getStringValue());
        assertEquals("S256", json.get("code_challenge_method").getStringValue());
    }

    @Test
    void omitsUnsetOptionalParameters() throws IOException {
        CodeChallengeAuthorizationRequest request = CodeChallengeAuthorizationRequest.builder()
            .clientId("s6BhdRkqt3")
            .codeChallenge(CODE_CHALLENGE)
            .build();

        JsonNode json = jsonMapper.writeValueToTree(request);

        assertEquals(3, json.size());
        assertEquals("code", json.get("response_type").getStringValue());
        assertEquals("s6BhdRkqt3", json.get("client_id").getStringValue());
        assertEquals(CODE_CHALLENGE, json.get("code_challenge").getStringValue());
        assertNull(json.get("code_challenge_method"));
        assertNull(json.get("redirect_uri"));
        assertNull(json.get("scope"));
        assertNull(json.get("state"));
    }

    @Test
    void deserializesFromSnakeCase() throws IOException {
        String body = "{\"response_type\":\"code\",\"client_id\":\"s6BhdRkqt3\",\"redirect_uri\":\"https://client.example.com/cb\",\"scope\":\"openid email\",\"state\":\"xyz\",\"code_challenge\":\"" + CODE_CHALLENGE + "\",\"code_challenge_method\":\"S256\"}";

        CodeChallengeAuthorizationRequest request = jsonMapper.readValue(body, CodeChallengeAuthorizationRequest.class);

        assertEquals("code", request.getResponseType());
        assertEquals("s6BhdRkqt3", request.getClientId());
        assertEquals("https://client.example.com/cb", request.getRedirectUri());
        assertEquals("openid email", request.getScope());
        assertEquals("xyz", request.getState());
        assertEquals(CODE_CHALLENGE, request.getCodeChallenge());
        assertEquals("S256", request.getCodeChallengeMethod());
    }

    @Test
    void deserializesWithoutCodeChallengeMethod() throws IOException {
        String body = "{\"response_type\":\"code\",\"client_id\":\"s6BhdRkqt3\",\"code_challenge\":\"" + CODE_CHALLENGE + "\"}";

        CodeChallengeAuthorizationRequest request = jsonMapper.readValue(body, CodeChallengeAuthorizationRequest.class);

        assertEquals(CODE_CHALLENGE, request.getCodeChallenge());
        assertNull(request.getCodeChallengeMethod());
    }

    @Test
    void builderSetsCodeChallengeFromPkceChallenge() {
        CodeChallengeAuthorizationRequest request = CodeChallengeAuthorizationRequest.builder()
            .clientId("s6BhdRkqt3")
            .pkceChallenge(new Pkce("S256", CODE_CHALLENGE, CODE_VERIFIER))
            .build();

        assertEquals(CODE_CHALLENGE, request.getCodeChallenge());
        assertEquals("S256", request.getCodeChallengeMethod());
    }

    @Test
    void builderRequiresCodeChallenge() {
        CodeChallengeAuthorizationRequest.Builder builder = CodeChallengeAuthorizationRequest.builder()
            .clientId("s6BhdRkqt3");

        assertThrows(NullPointerException.class, builder::build);
    }

    @Test
    void builderRequiresClientId() {
        CodeChallengeAuthorizationRequest.Builder builder = CodeChallengeAuthorizationRequest.builder()
            .codeChallenge(CODE_CHALLENGE);

        assertThrows(NullPointerException.class, builder::build);
    }

    @Test
    void builderRequiresResponseType() {
        CodeChallengeAuthorizationRequest.Builder builder = CodeChallengeAuthorizationRequest.builder()
            .clientId("s6BhdRkqt3")
            .codeChallenge(CODE_CHALLENGE)
            .responseType(null);

        assertThrows(NullPointerException.class, builder::build);
    }
}
