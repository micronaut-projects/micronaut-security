package io.micronaut.security.oauth2.endpoint.token.request;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AccessTokenRequestTest {

    @Test
    void resourceIsEmptyWhenAbsent() {
        assertTrue(new AccessTokenRequest(Map.of("grant_type", "authorization_code")).getResource().isEmpty());
        assertTrue(new AccessTokenRequest(null).getResource().isEmpty());
    }

    @Test
    void singleResource() {
        AccessTokenRequest request = new AccessTokenRequest(Map.of("resource", "https://api.example.com/app/"));
        assertEquals(List.of("https://api.example.com/app/"), request.getResource());
    }

    @Test
    void repeatedResourceParameters() {
        AccessTokenRequest request = new AccessTokenRequest(Map.of("resource",
            List.of("https://cal.example.com/", "https://contacts.example.com/")));
        assertEquals(List.of("https://cal.example.com/", "https://contacts.example.com/"), request.getResource());
    }

    @Test
    void resourceAsArray() {
        AccessTokenRequest request = new AccessTokenRequest(Map.of("resource",
            new String[] {"https://cal.example.com/", "https://contacts.example.com/"}));
        assertEquals(List.of("https://cal.example.com/", "https://contacts.example.com/"), request.getResource());
    }

    @Test
    void codeVerifier() {
        // Example from RFC 7636 Appendix B
        AccessTokenRequest request = new AccessTokenRequest(Map.of(
            "grant_type", "authorization_code",
            "code", "SplxlOBeZQQYbYS6WxSbIA",
            "code_verifier", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assertEquals("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", request.getCodeVerifier());
    }

    @Test
    void codeVerifierIsNullWhenAbsent() {
        assertNull(new AccessTokenRequest(Map.of("grant_type", "authorization_code")).getCodeVerifier());
    }

    @Test
    void jwtBearerClientAssertion() {
        // RFC 7523 Section 2.2, with a placeholder instead of a real JWT
        AccessTokenRequest request = new AccessTokenRequest(Map.of(
            "grant_type", "authorization_code",
            "code", "n0esc3NRze7LTCu7iYzS6a5acc3f0ogp4",
            "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion", "header.payload.signature"));
        assertEquals(AccessTokenRequest.CLIENT_ASSERTION_TYPE_JWT_BEARER, request.getClientAssertionType());
        assertEquals("header.payload.signature", request.getClientAssertion());
    }

    @Test
    void clientAssertionIsNullWhenAbsent() {
        AccessTokenRequest request = new AccessTokenRequest(Map.of("grant_type", "authorization_code"));
        assertNull(request.getClientAssertionType());
        assertNull(request.getClientAssertion());
    }

    @Test
    void blankResourceValuesAreIgnored() {
        assertTrue(new AccessTokenRequest(Map.of("resource", " ")).getResource().isEmpty());
        AccessTokenRequest request = new AccessTokenRequest(Map.of("resource",
            Arrays.asList("https://cal.example.com/", "", null)));
        assertEquals(List.of("https://cal.example.com/"), request.getResource());
    }
}
