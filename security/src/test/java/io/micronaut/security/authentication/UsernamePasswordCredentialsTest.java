package io.micronaut.security.authentication;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

class UsernamePasswordCredentialsTest {

    @Test
    void decodesBase64Credentials() {
        // Non-secret example of RFC 7617 Section 2
        UsernamePasswordCredentials credentials = UsernamePasswordCredentials.decodeBase64("QWxhZGRpbjpvcGVuIHNlc2FtZQ==");

        assertNotNull(credentials);
        assertEquals("Aladdin", credentials.getUsername());
        assertEquals("open sesame", credentials.getPassword());
    }

    @Test
    void splitsAtTheFirstColon() {
        UsernamePasswordCredentials credentials = UsernamePasswordCredentials.decodeBase64(encode("user:pass:word"));

        assertNotNull(credentials);
        assertEquals("user", credentials.getUsername());
        assertEquals("pass:word", credentials.getPassword());
    }

    @Test
    void usernameAndPasswordMayBeEmpty() {
        UsernamePasswordCredentials credentials = UsernamePasswordCredentials.decodeBase64(encode(":"));

        assertNotNull(credentials);
        assertEquals("", credentials.getUsername());
        assertEquals("", credentials.getPassword());
    }

    @Test
    void decodesUtf8Credentials() {
        UsernamePasswordCredentials credentials = UsernamePasswordCredentials.decodeBase64(encode("jos\u00e9:contrase\u00f1a"));

        assertNotNull(credentials);
        assertEquals("jos\u00e9", credentials.getUsername());
        assertEquals("contrase\u00f1a", credentials.getPassword());
    }

    @Test
    void returnsNullWithoutDelimiter() {
        assertNull(UsernamePasswordCredentials.decodeBase64(encode("userpassword")));
    }

    @Test
    void returnsNullForInvalidBase64() {
        assertNull(UsernamePasswordCredentials.decodeBase64("!!!"));
    }

    private static String encode(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }
}
