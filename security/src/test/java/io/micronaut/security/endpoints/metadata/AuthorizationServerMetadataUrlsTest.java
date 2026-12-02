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
        // Absolute URLs with a host are published as is, whatever their scheme (current behaviour, see the guide).
        "https://as.example.com, NULL, http://other.example.com/token, http://other.example.com/token",
        "https://as.example.com, NULL, ftp://other.example.com/x, ftp://other.example.com/x",
    })
    void absoluteUrl(String issuer, String contextPath, String value, String expected) {
        ServerContextPathProvider contextPathProvider = () -> contextPath;
        assertEquals(expected, AuthorizationServerMetadataUrls.absoluteUrl(issuer, value, contextPathProvider));
    }
}
