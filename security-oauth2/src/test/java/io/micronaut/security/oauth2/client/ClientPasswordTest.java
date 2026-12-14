package io.micronaut.security.oauth2.client;

import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpRequest;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ClientPasswordTest {

    // Non-secret example values of RFC 6749 Section 2.3.1
    private static final String CLIENT_ID = "s6BhdRkqt3";
    private static final String CLIENT_SECRET = "7Fjfp0ZBr1KtDRbnfVdmIw";

    @Test
    void toStringMasksTheClientSecret() {
        String str = new ClientPassword(CLIENT_ID, CLIENT_SECRET).toString();

        assertEquals("ClientPassword[clientId=" + CLIENT_ID + ", clientSecret=****]", str);
        assertFalse(str.contains(CLIENT_SECRET));
    }

    @Test
    void formDecodesTheClientIdAndTheClientSecretOfBasicCredentials() {
        // client id "my:client", client secret "a+b c%d&e"
        ClientPassword clientPassword = ClientPassword.of(basic("my%3Aclient:a%2Bb+c%25d%26e"));

        assertNotNull(clientPassword);
        assertEquals("my:client", clientPassword.clientId());
        assertEquals("a+b c%d&e", clientPassword.clientSecret());
    }

    @Test
    void splitsBasicCredentialsAtTheFirstColonBeforeFormDecoding() {
        ClientPassword clientPassword = ClientPassword.of(basic(CLIENT_ID + ":a%3Ab:c"));

        assertNotNull(clientPassword);
        assertEquals(CLIENT_ID, clientPassword.clientId());
        assertEquals("a:b:c", clientPassword.clientSecret());
    }

    @Test
    void rejectsBasicCredentialsWhichAreNotValidlyFormEncoded() {
        assertNull(ClientPassword.of(basic(CLIENT_ID + ":100%")));
        assertNull(ClientPassword.of(basic("%zz:" + CLIENT_SECRET)));
    }

    @Test
    void rejectsBasicCredentialsWhichAreBlankAfterFormDecoding() {
        assertNull(ClientPassword.of(basic(CLIENT_ID + ":+")));
        assertNull(ClientPassword.of(basic("%20:" + CLIENT_SECRET)));
    }

    @Test
    void doesNotFormDecodeTheClientPasswordOfTheRequestBody() {
        ClientPassword clientPassword = ClientPassword.of(Map.of("client_id", "my%3Aclient", "client_secret", "a%2Bb"));

        assertNotNull(clientPassword);
        assertEquals("my%3Aclient", clientPassword.clientId());
        assertEquals("a%2Bb", clientPassword.clientSecret());
    }

    @Test
    void readsClientPasswordFromBasicAuthorizationHeader() {
        ClientPassword clientPassword = ClientPassword.of(headers(basic(CLIENT_ID + ":" + CLIENT_SECRET)));

        assertNotNull(clientPassword);
        assertEquals(CLIENT_ID, clientPassword.clientId());
        assertEquals(CLIENT_SECRET, clientPassword.clientSecret());
    }

    @Test
    void clientSecretMayContainTheDelimiter() {
        ClientPassword clientPassword = ClientPassword.of(headers(basic(CLIENT_ID + ":abc:def")));

        assertNotNull(clientPassword);
        assertEquals(CLIENT_ID, clientPassword.clientId());
        assertEquals("abc:def", clientPassword.clientSecret());
    }

    @Test
    void returnsNullWithoutAuthorizationHeader() {
        assertNull(ClientPassword.of(HttpRequest.GET("/token").getHeaders()));
    }

    @Test
    void returnsNullForEmptyAuthorizationHeader() {
        assertNull(ClientPassword.of(headers("")));
    }

    @Test
    void returnsNullForOtherAuthenticationScheme() {
        assertNull(ClientPassword.of(headers("Bearer " + encode(CLIENT_ID + ":" + CLIENT_SECRET))));
    }

    @Test
    void returnsNullForInvalidBase64() {
        assertNull(ClientPassword.of(headers("Basic not*base64")));
    }

    @Test
    void returnsNullWithoutDelimiter() {
        assertNull(ClientPassword.of(headers(basic(CLIENT_ID + CLIENT_SECRET))));
    }

    @Test
    void returnsNullForBlankClientId() {
        assertNull(ClientPassword.of(headers(basic(":" + CLIENT_SECRET))));
        assertNull(ClientPassword.of(headers(basic("  :" + CLIENT_SECRET))));
    }

    @Test
    void returnsNullForBlankClientSecret() {
        assertNull(ClientPassword.of(headers(basic(CLIENT_ID + ":"))));
        assertNull(ClientPassword.of(headers(basic(CLIENT_ID + ":  "))));
    }

    @Test
    void returnsNullForNullAuthorizationHeaderValue() {
        assertNull(ClientPassword.of((String) null));
    }

    @Test
    void readsClientPasswordFromBody() {
        ClientPassword clientPassword = ClientPassword.of(Map.<String, Object>of("client_id", CLIENT_ID, "client_secret", CLIENT_SECRET));

        assertNotNull(clientPassword);
        assertEquals(CLIENT_ID, clientPassword.clientId());
        assertEquals(CLIENT_SECRET, clientPassword.clientSecret());
    }

    @Test
    void returnsNullForNullBody() {
        assertNull(ClientPassword.of((Map<String, Object>) null));
    }

    @Test
    void returnsNullForBodyWithoutClientId() {
        assertNull(ClientPassword.of(Map.<String, Object>of("client_secret", CLIENT_SECRET)));
    }

    @Test
    void returnsNullForBodyWithoutClientSecret() {
        assertNull(ClientPassword.of(Map.<String, Object>of("client_id", CLIENT_ID)));
    }

    @Test
    void readsClientPasswordFromRequestAuthorizationHeader() {
        MutableHttpRequest<?> request = HttpRequest.POST("/token", "")
            .header(HttpHeaders.AUTHORIZATION, basic(CLIENT_ID + ":" + CLIENT_SECRET));

        ClientPassword clientPassword = ClientPassword.of(request);

        assertNotNull(clientPassword);
        assertEquals(CLIENT_ID, clientPassword.clientId());
        assertEquals(CLIENT_SECRET, clientPassword.clientSecret());
    }

    @Test
    void rejectsRequestWhichUsesBothAuthenticationMethods() {
        Map<String, Object> body = new HashMap<>();
        body.put("client_id", CLIENT_ID);
        body.put("client_secret", CLIENT_SECRET);
        MutableHttpRequest<?> request = HttpRequest.POST("/token", body)
            .header(HttpHeaders.AUTHORIZATION, basic(CLIENT_ID + ":" + CLIENT_SECRET));

        assertNull(ClientPassword.of(request));
    }

    @Test
    void acceptsBasicCredentialsWithAClientIdInTheBody() {
        Map<String, Object> body = new HashMap<>();
        body.put("client_id", CLIENT_ID);
        MutableHttpRequest<?> request = HttpRequest.POST("/token", body)
            .header(HttpHeaders.AUTHORIZATION, basic(CLIENT_ID + ":" + CLIENT_SECRET));

        ClientPassword clientPassword = ClientPassword.of(request);

        assertNotNull(clientPassword);
        assertEquals(CLIENT_ID, clientPassword.clientId());
        assertEquals(CLIENT_SECRET, clientPassword.clientSecret());
    }

    @Test
    void doesNotFallBackToTheBodyIfTheBasicCredentialsAreInvalid() {
        for (String authorization : new String[] {"Basic !!!", "Basic", "basic " + encode(CLIENT_ID), basic(CLIENT_ID + ":")}) {
            Map<String, Object> body = new HashMap<>();
            body.put("client_id", CLIENT_ID);
            body.put("client_secret", CLIENT_SECRET);
            MutableHttpRequest<?> request = HttpRequest.POST("/token", body)
                .header(HttpHeaders.AUTHORIZATION, authorization);

            assertNull(ClientPassword.of(request), authorization);
        }
    }

    @Test
    void readsClientPasswordFromRequestBodyIfTheAuthorizationHeaderUsesAnotherScheme() {
        Map<String, Object> body = new HashMap<>();
        body.put("client_id", CLIENT_ID);
        body.put("client_secret", CLIENT_SECRET);
        MutableHttpRequest<?> request = HttpRequest.POST("/token", body)
            .header(HttpHeaders.AUTHORIZATION, "Bearer abc");

        assertEquals(new ClientPassword(CLIENT_ID, CLIENT_SECRET), ClientPassword.of(request));
    }

    @Test
    void returnsNullForBodyParametersWhichAreNotStrings() {
        assertNull(ClientPassword.of(Map.<String, Object>of("client_id", CLIENT_ID, "client_secret", List.of(CLIENT_SECRET))));
        assertNull(ClientPassword.of(Map.<String, Object>of("client_id", CLIENT_ID, "client_secret", 123)));
        assertNull(ClientPassword.of(Map.<String, Object>of("client_id", List.of(CLIENT_ID), "client_secret", CLIENT_SECRET)));
    }

    @Test
    void returnsNullForBlankBodyParameters() {
        assertNull(ClientPassword.of(Map.<String, Object>of("client_id", CLIENT_ID, "client_secret", "")));
        assertNull(ClientPassword.of(Map.<String, Object>of("client_id", CLIENT_ID, "client_secret", "  ")));
        assertNull(ClientPassword.of(Map.<String, Object>of("client_id", " ", "client_secret", CLIENT_SECRET)));
    }

    @Test
    void constructorRejectsBlankValues() {
        assertThrows(IllegalArgumentException.class, () -> new ClientPassword(null, CLIENT_SECRET));
        assertThrows(IllegalArgumentException.class, () -> new ClientPassword(" ", CLIENT_SECRET));
        assertThrows(IllegalArgumentException.class, () -> new ClientPassword(CLIENT_ID, null));
        assertThrows(IllegalArgumentException.class, () -> new ClientPassword(CLIENT_ID, ""));
    }

    @Test
    void equalsAndHashCode() {
        ClientPassword clientPassword = new ClientPassword(CLIENT_ID, CLIENT_SECRET);

        assertEquals(new ClientPassword(CLIENT_ID, CLIENT_SECRET), clientPassword);
        assertEquals(new ClientPassword(CLIENT_ID, CLIENT_SECRET).hashCode(), clientPassword.hashCode());
        assertNotEquals(new ClientPassword(CLIENT_ID, "other-secret"), clientPassword);
        assertNotEquals(new ClientPassword("other-client", CLIENT_SECRET), clientPassword);
        assertNotEquals(clientPassword, null);
        assertNotEquals(clientPassword, CLIENT_ID);
    }

    @Test
    void readsClientPasswordFromRequestBodyWithoutAuthorizationHeader() {
        Map<String, Object> body = new HashMap<>();
        body.put("client_id", CLIENT_ID);
        body.put("client_secret", CLIENT_SECRET);
        MutableHttpRequest<?> request = HttpRequest.POST("/token", body);

        ClientPassword clientPassword = ClientPassword.of(request);

        assertNotNull(clientPassword);
        assertEquals(CLIENT_ID, clientPassword.clientId());
        assertEquals(CLIENT_SECRET, clientPassword.clientSecret());
    }

    @Test
    void returnsNullForRequestWithoutAuthorizationHeaderOrBody() {
        assertNull(ClientPassword.of(HttpRequest.GET("/token")));
    }

    private static HttpHeaders headers(String authorization) {
        MutableHttpRequest<?> request = HttpRequest.POST("/token", "")
            .header(HttpHeaders.AUTHORIZATION, authorization);
        return request.getHeaders();
    }

    private static String basic(String credentials) {
        return "Basic " + encode(credentials);
    }

    private static String encode(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }
}
