package io.micronaut.security.oauth2.client.metadata;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class ClientIdUrlTest {

    private static final String PORT = "The client identifier URL has a port which is not allowed";

    @ParameterizedTest
    @ValueSource(strings = {
        "https://example.org/client-metadata.json",
        "https://example.org/a/b.json",
        "HTTPS://example.org/client-metadata",
        "https://[2606:4700::1111]/client-metadata",
        "https://example.org:443/client-metadata",
        "https://example.org/.well-known/client-metadata",
        "https://example.org/a..b",
        "https://example.org/...",
        "https://example.org/.hidden/",
        "https://example.org/client-metadata/"
    })
    void acceptsClientMetadataDocumentUrls(String clientId) {
        assertNull(validate(clientId, false, false));
        assertNull(validate(clientId, true, true));
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://example.org/client-metadata", "Http://example.org/client-metadata", "http://example.org:80/client-metadata"})
    void acceptsHttpOnlyWhenAllowed(String clientId) {
        assertNull(validate(clientId, true, false));
        assertEquals("The client identifier must be an absolute https URL", validate(clientId, false, true));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://example.org:8443/client-metadata", "https://example.org:80/client-metadata", "https://example.org:1/client-metadata",
        "https://example.org:65535/client-metadata", "https://example.org:22/client-metadata"})
    void acceptsCustomPortsOnlyWhenAllowed(String clientId) {
        assertNull(validate(clientId, false, true));
        assertEquals(PORT, validate(clientId, true, false));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://example.org:0/client-metadata", "https://example.org:65536/client-metadata", "https://example.org:99999/client-metadata"})
    void neverAcceptsInvalidPorts(String clientId) {
        assertEquals(PORT, validate(clientId, false, true));
    }

    @Test
    void theHttpPortIsNotTheDefaultPortOfHttps() {
        assertEquals(PORT, validate("http://example.org:443/client-metadata", true, false));
    }

    private static String validate(String clientId, boolean allowHttp, boolean allowCustomPorts) {
        return ClientIdUrl.validate(clientId, ClientMetadataHttpClientConfigurationPropertiesTest.configuration(allowHttp, allowCustomPorts, false));
    }

    @ParameterizedTest
    @MethodSource("invalidClientIdentifiers")
    void rejectsClientIdentifiersWhichAreNotClientMetadataDocumentUrls(String clientId, String expectedMessage) {
        assertEquals(expectedMessage, validate(clientId, false, false));
    }

    @Test
    void acceptsTheMaximumLength() {
        assertNull(validate("https://example.org/" + "a".repeat(492), false, false));
    }

    @ParameterizedTest
    @NullSource
    void rejectsNullClientIdentifier(String clientId) {
        assertEquals("The client identifier is empty; it must be the URL of the client metadata document",
            validate(clientId, false, false));
    }

    static Stream<Arguments> invalidClientIdentifiers() {
        return invalidClientIdentifiers("The client identifier must be an absolute https URL");
    }

    static Stream<Arguments> invalidClientIdentifiersWithOptOuts() {
        return invalidClientIdentifiers("The client identifier must be an absolute http or https URL");
    }

    private static Stream<Arguments> invalidClientIdentifiers(String notHttp) {
        String notUrl = "The client identifier is not a valid URL; it must be the URL of the client metadata document";
        String noHost = "The client identifier URL has no host";
        String noPath = "The client identifier URL has no path; the client metadata document must be published at a path such as /client-metadata.json";
        String query = "The client identifier URL must not contain a query";
        String tooLong = "The client identifier must not be longer than 512 characters";
        String dotSegment = "The client identifier URL must not contain '.' or '..' path segments";
        return Stream.of(
            Arguments.of("", "The client identifier is empty; it must be the URL of the client metadata document"),
            Arguments.of("   ", notUrl),
            Arguments.of("not a url", notUrl),
            Arguments.of("https://example.org\\client-metadata", notUrl),
            Arguments.of("client-id", notHttp),
            Arguments.of("/oauth/client-metadata", notHttp),
            Arguments.of("file:///etc/passwd", notHttp),
            Arguments.of("ftp://example.org/client-metadata", notHttp),
            Arguments.of("https:///client-metadata", noHost),
            Arguments.of("https://:443/client-metadata", noHost),
            Arguments.of("https://user:password@example.org/client-metadata", "The client identifier URL must not contain user information"),
            Arguments.of("https://example.org/client-metadata#fragment", "The client identifier URL must not contain a fragment"),
            Arguments.of("https://example.org/client-metadata#", "The client identifier URL must not contain a fragment"),
            Arguments.of("https://example.org", noPath),
            Arguments.of("https://example.org/", noPath),
            Arguments.of("https://example.org?version=1", noPath),
            Arguments.of("https://example.org/client-metadata?version=1", query),
            Arguments.of("https://example.org/client-metadata?", query),
            Arguments.of("https://example.org/" + "a".repeat(493), tooLong),
            Arguments.of(" ".repeat(513), tooLong),
            Arguments.of("https://example.org/./client-metadata", dotSegment),
            Arguments.of("https://example.org/oauth/../client-metadata", dotSegment),
            Arguments.of("https://example.org/oauth/%2e%2e/client-metadata", dotSegment),
            Arguments.of("https://example.org/oauth/%2E/client-metadata", dotSegment),
            Arguments.of("https://example.org/a%2F..%2Fb", dotSegment),
            Arguments.of("https://example.org/oauth/..", dotSegment),
            Arguments.of("https://example.org/oauth/.", dotSegment)
        );
    }
}
