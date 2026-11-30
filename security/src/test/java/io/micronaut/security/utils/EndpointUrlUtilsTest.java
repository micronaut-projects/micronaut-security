package io.micronaut.security.utils;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EndpointUrlUtilsTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
        https://a/b                  | true  | true  | false
        HTTP://a                     | true  | true  | false
        http://idp.example.com:8443/ | true  | true  | false
        example.com/token            | false | false | true
        /token                       | false | false | false
        localhost:8080/token         | false | true  | true
        htps://a                     | false | true  | false
        https:///x                   | false | true  | false
        user:secret@host/token       | false | true  | false
        'a b'                        | false | false | true
        http://keycloak_1:8080/token | true  | true  | false
        http://u@keycloak_1/token    | false | true  | false
        """)
    void classifiesUrls(String value, boolean absoluteHttpUrl, boolean hasScheme, boolean canPrefixWithHttps) {
        assertEquals(absoluteHttpUrl, EndpointUrlUtils.isAbsoluteHttpUrl(value), "isAbsoluteHttpUrl");
        assertEquals(hasScheme, EndpointUrlUtils.hasScheme(value), "hasScheme");
        assertEquals(canPrefixWithHttps, EndpointUrlUtils.canPrefixWithHttps(value), "canPrefixWithHttps");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void blankValues(String value) {
        assertFalse(EndpointUrlUtils.isAbsoluteHttpUrl(value));
        assertFalse(EndpointUrlUtils.hasScheme(value));
        assertFalse(EndpointUrlUtils.canPrefixWithHttps(value));
        assertEquals(value == null ? "" : value, EndpointUrlUtils.sanitize(value));
    }

    @Test
    void longValueIsAbbreviated() {
        String value = "idp.example.com/" + "a".repeat(10_000);
        String sanitized = EndpointUrlUtils.sanitize(value);
        assertEquals(value.substring(0, EndpointUrlUtils.MAX_LENGTH) + "... (10016 characters)", sanitized);
    }

    @Test
    void valueOfMaximumLengthIsNotAbbreviated() {
        String value = "a".repeat(EndpointUrlUtils.MAX_LENGTH);
        assertEquals(value, EndpointUrlUtils.sanitize(value));
    }

    @Test
    void lineBreaksAndControlCharactersAreReplaced() {
        assertEquals("idp.example.com/token__WARN forged_x", EndpointUrlUtils.sanitize("idp.example.com/token\r\nWARN forged\tx"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
        user:secret@idp.example.com/token          | ***@idp.example.com/token
        https://user:secret@idp.example.com/token  | https://***@idp.example.com/token
        https://a:b@c@idp.example.com?x=1          | https://***@idp.example.com?x=1
        user:secret@idp.example.com                | ***@idp.example.com
        https://idp.example.com/token@v2           | https://idp.example.com/token@v2
        /path@segment                              | /path@segment
        https://idp.example.com#frag@x             | https://idp.example.com#frag@x
        """)
    void userInformationIsRedacted(String value, String expected) {
        assertEquals(expected, EndpointUrlUtils.sanitize(value));
    }
}
