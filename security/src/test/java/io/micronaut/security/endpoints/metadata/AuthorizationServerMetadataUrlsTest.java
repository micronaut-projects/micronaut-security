package io.micronaut.security.endpoints.metadata;

import io.micronaut.http.context.ServerContextPathProvider;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

class AuthorizationServerMetadataUrlsTest {

    @ParameterizedTest(name = "issuer {0}, context path {1}, value {2} -> {3}")
    @CsvSource(nullValues = "NULL", value = {
        "https://as.example.com, NULL, /token, https://as.example.com/token",
        "https://as.example.com/tenant1, NULL, /token, https://as.example.com/token",
        "https://as.example.com:8443/tenant1, NULL, /token, https://as.example.com:8443/token",
        "https://as.example.com, /ctx, /token, https://as.example.com/ctx/token",
        "https://as.example.com, /ctx, https://other.example.com/token, https://other.example.com/token",
        "https://as.example.com, NULL, NULL, NULL",
        "https://as.example.com, NULL, ' ', NULL",
        "https://as.example.com, NULL, as.example.com/token, NULL",
        "https://as.example.com, NULL, localhost:8080/token, NULL",
        "https://as.example.com, NULL, https://as.example.com/{tenant}/token, NULL",
        "https://as.example.com, NULL, /a b, NULL",
        "https://as.example.com, NULL, urn:example:token, NULL",
        "https://as.example.com, NULL, //evil.example/token, NULL",
        "https://as.example.com, NULL, /token?x=1, https://as.example.com/token?x=1",
        // Dot segments are published as configured; they stay on the issuer's origin.
        "https://as.example.com, NULL, /../x, https://as.example.com/../x",
        "https://as.example.com, NULL, http://other.example.com/token, http://other.example.com/token",
        "https://as.example.com, NULL, HTTPS://other.example.com/token, HTTPS://other.example.com/token",
        "https://as.example.com, NULL, ftp://other.example.com/x, NULL",
        "https://as.example.com, NULL, file://other.example.com/x, NULL",
        "https://as.example.com, NULL, javascript://other.example.com/x, NULL",
        "https://as.example.com, NULL, https://user:secret@other.example.com/token, NULL",
        "https://as.example.com, NULL, https://under_score.example/token, NULL",
    })
    void absoluteUrl(String issuer, String contextPath, String value, String expected) {
        ServerContextPathProvider contextPathProvider = () -> contextPath;
        assertEquals(expected, AuthorizationServerMetadataUrls.absoluteUrl(issuer, value, contextPathProvider));
    }

    @ParameterizedTest(name = "origin of {0} is {1}")
    @CsvSource({
        "https://as.example.com, https://as.example.com",
        "https://as.example.com/tenant1, https://as.example.com",
        "https://as.example.com:8443/a/b, https://as.example.com:8443",
        "https://as.example.com?x=1, https://as.example.com",
        "https://as.example.com#f, https://as.example.com",
        "https://user@as.example.com/t, https://user@as.example.com",
    })
    void origin(String issuer, String expected) {
        assertEquals(expected, AuthorizationServerMetadataUrls.origin(issuer));
    }

    @ParameterizedTest
    @CsvSource(nullValues = "NULL", value = {
        "https://as.example.com/docs, true",
        "HTTP://as.example.com, true",
        "/docs, false",
        "javascript:alert(1), false",
        "https://user:pw@as.example.com/docs, false",
        "https://a b, false",
        "NULL, false",
        "' ', false",
    })
    void isHttpUrl(String url, boolean expected) {
        assertEquals(expected, AuthorizationServerMetadataUrls.isHttpUrl(url));
    }

    @ParameterizedTest
    @CsvSource({"/keys, /keys", "keys, /keys", "a/b, /a/b"})
    void withLeadingSlash(String path, String expected) {
        assertEquals(expected, AuthorizationServerMetadataUrls.withLeadingSlash(path));
    }
}
