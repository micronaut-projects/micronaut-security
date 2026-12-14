package io.micronaut.security.oauth2.client.metadata;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class ClientIdUrlTest {

    private static final String PORT = "The client identifier URL has a port which is not allowed";
    private static final String PATH_REQUIRED = "The client identifier URL has no path; it must have at least the path /";
    private static final String NO_PATH = "The client identifier URL has no path; the client metadata document must be published at a path such as /client-metadata.json";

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

    private static String validateWithRootPath(String clientId, boolean allowHttp, boolean allowCustomPorts) {
        return ClientIdUrl.validate(clientId, ClientMetadataHttpClientConfigurationPropertiesTest.configuration(allowHttp, allowCustomPorts, false, true));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.example.com/", "HTTPS://app.example.com/", "https://app.example.com:443/", "https://[2606:4700::1111]/"})
    void acceptsTheRootPathOnlyWhenAllowed(String clientId) {
        assertNull(validateWithRootPath(clientId, false, false));
        assertEquals(NO_PATH, validate(clientId, false, false));
        assertEquals(NO_PATH, validate(clientId, true, true));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.example.com", "https://app.example.com:443", "https://app.example.com?a=b", "https://app.example.com#f"})
    void rejectsAnEmptyPathAlsoWhenTheRootPathIsAllowed(String clientId) {
        String expected = clientId.endsWith("#f") ? "The client identifier URL must not contain a fragment" : PATH_REQUIRED;
        assertEquals(expected, validateWithRootPath(clientId, false, false));
        assertEquals(expected, validateWithRootPath(clientId, true, true));
    }

    /**
     * Each client identifier which is rejected without the setting, with its result with the setting: a new invalid client
     * identifier must be classified here too.
     */
    @ParameterizedTest
    @MethodSource("invalidClientIdentifiersWithTheRootPath")
    void theRootPathSettingChangesNoOtherRule(String clientId, @Nullable String expectedMessage) {
        assertEquals(expectedMessage, validateWithRootPath(clientId, false, false));
    }

    @Test
    void everyInvalidClientIdentifierIsClassifiedWithTheRootPath() {
        assertEquals(invalidClientIdentifiers().map(arguments -> arguments.get()[0]).toList(),
            invalidClientIdentifiersWithTheRootPath().map(arguments -> arguments.get()[0]).toList());
    }

    static Stream<Arguments> invalidClientIdentifiersWithTheRootPath() {
        Map<String, @Nullable String> changed = new HashMap<>();
        changed.put("https://example.org", PATH_REQUIRED);
        changed.put("https://example.org/", null);
        changed.put("https://example.org?version=1", PATH_REQUIRED);
        return invalidClientIdentifiers().map(arguments -> {
            String clientId = (String) arguments.get()[0];
            return changed.containsKey(clientId) ? Arguments.of(clientId, changed.get(clientId)) : arguments;
        });
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "https://app.example.com/?a=b | The client identifier URL must not contain a query",
        "https://app.example.com/? | The client identifier URL must not contain a query",
        "https://app.example.com/#f | The client identifier URL must not contain a fragment",
        "https://user@app.example.com/ | The client identifier URL must not contain user information",
        "http://app.example.com/ | The client identifier must be an absolute https URL",
        "https://app.example.com:8443/ | The client identifier URL has a port which is not allowed",
        "https:/// | The client identifier URL has no host",
        "https://app.example.com/./ | The client identifier URL must not contain '.' or '..' path segments",
        "https://app.example.com/../ | The client identifier URL must not contain '.' or '..' path segments"
    })
    void rejectsTheRootPathWhenAnotherRuleIsBroken(String clientId, String expectedMessage) {
        assertEquals(expectedMessage, validateWithRootPath(clientId, false, false));
    }

    /**
     * Without the setting, a client identifier with the path / and another violation gets the message it got before the
     * setting existed: the checks run in the same order.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "https://app.example.com/?a=b | " + NO_PATH,
        "https://app.example.com/? | " + NO_PATH,
        "https://app.example.com/#f | The client identifier URL must not contain a fragment",
        "https://user@app.example.com/ | The client identifier URL must not contain user information",
        "https://app.example.com/../ | The client identifier URL must not contain '.' or '..' path segments",
        "https://app.example.com/./ | The client identifier URL must not contain '.' or '..' path segments"
    })
    void combinedViolationsKeepTheirMessageWithoutTheSetting(String clientId, String expectedMessage) {
        assertEquals(expectedMessage, validate(clientId, false, false));
    }

    @Test
    void acceptsHttpAndCustomPortsOnTheRootPathOnlyWithTheirOwnSettings() {
        assertNull(validateWithRootPath("http://app.example.com/", true, false));
        assertNull(validateWithRootPath("https://app.example.com:8443/", false, true));
        assertNull(validateWithRootPath("http://app.example.com:8080/", true, true));
        assertEquals("The client identifier must be an absolute https URL", validateWithRootPath("http://app.example.com/", false, true));
        assertEquals(PORT, validateWithRootPath("https://app.example.com:8443/", true, false));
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
