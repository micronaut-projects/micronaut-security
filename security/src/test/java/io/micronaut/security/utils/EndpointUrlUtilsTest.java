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
        'a b'                        | false | false | false
        'a.b c'                      | false | false | true
        idp.example.com/t?k=v        | false | false | false
        idp.example.com/t#f          | false | false | false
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
        assertEquals(value == null || value.isEmpty() ? "" : "<" + value.length() + " characters hidden>", EndpointUrlUtils.sanitize(value));
    }

    @Test
    void valueWhichDoesNotLookLikeAUrlIsHidden() {
        assertEquals("<27 characters hidden>", EndpointUrlUtils.sanitize("s3cret-fixture-not-a-secret"));
        assertFalse(EndpointUrlUtils.canPrefixWithHttps("s3cret-fixture-not-a-secret"));
        assertEquals("Set a URL which starts with https:// (or http://)", EndpointUrlUtils.advice("s3cret-fixture-not-a-secret"));
        assertEquals("<9 characters hidden>", EndpointUrlUtils.sanitize("localhost"));
        assertEquals("localhost:8080", EndpointUrlUtils.sanitize("localhost:8080"));
    }

    @Test
    void longValueIsAbbreviated() {
        String value = "idp.example.com/" + "a".repeat(10_000);
        String sanitized = EndpointUrlUtils.sanitize(value);
        assertEquals(value.substring(0, EndpointUrlUtils.MAX_LENGTH) + "... (10016 characters)", sanitized);
    }

    @Test
    void valueOfMaximumLengthIsNotAbbreviated() {
        String value = "/" + "a".repeat(EndpointUrlUtils.MAX_LENGTH - 1);
        assertEquals(value, EndpointUrlUtils.sanitize(value));
    }

    @Test
    void lineBreaksAndControlCharactersAreReplaced() {
        assertEquals("idp.example.com/token__WARN forged_x", EndpointUrlUtils.sanitize("idp.example.com/token\r\nWARN forged\tx"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
        idp.example.com/token          | Set a URL which starts with https:// (or http://), for example [https://idp.example.com/token]
        /token                         | Set a URL which starts with https:// (or http://)
        https:///token                 | Put the host name after https://
        HTTP:///token                  | Put the host name after http://
        localhost:8080/token           | It is read as a URL with the scheme [localhost], not as a host name. Set a URL which starts with https:// (or http://), for example [https://localhost:8080/token]
        user:secret@idp.example.com/x  | It is read as a URL with a scheme other than http or https. Set a URL which starts with https:// (or http://)
        htps://idp.example.com         | The scheme [htps] is not http or https. Set a URL which starts with https:// (or http://)
        ftp://u:p@idp.example.com      | The scheme [ftp] is not http or https. Set a URL which starts with https:// (or http://)
        user:secret@host/x://y         | The scheme is not http or https. Set a URL which starts with https:// (or http://)
        """)
    void advice(String value, String expected) {
        assertEquals(expected, EndpointUrlUtils.advice(value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"\u2028", "\u2029", "\u202E", "\u200E", "\u0085", "\u001B", "\uD800"})
    void lineSeparatorsAndFormatCharactersAreReplaced(String unsafe) {
        assertEquals("a_b", EndpointUrlUtils.printable("a" + unsafe + "b"));
        assertEquals("idp.example.com/a_b", EndpointUrlUtils.sanitize("idp.example.com/a" + unsafe + "b"));
    }

    @Test
    void printableReplacesControlCharactersWithoutRedacting() {
        assertEquals("user@acme_WARN forged", EndpointUrlUtils.printable("user@acme\nWARN forged"));
        assertEquals("", EndpointUrlUtils.printable(null));
        assertEquals("a".repeat(EndpointUrlUtils.MAX_LENGTH) + "... (201 characters)", EndpointUrlUtils.printable("a".repeat(201)));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
        user:secret@idp.example.com/token          | ***@idp.example.com/token
        https://user:secret@idp.example.com/token  | https://***@idp.example.com/token
        https://a:b@c@idp.example.com?x=1          | https://***@idp.example.com?***
        user:secret@idp.example.com                | ***@idp.example.com
        https://idp.example.com/token@v2           | https://***@v2
        /path@segment                              | ***@segment
        https://idp.example.com#frag@x             | https://***@x
        user:secret@host/x://y                     | ***@host/x://y
        1http://u:p@host/x                         | ***@host/x
        //user:pass@host/token                     | ***@host/token
        https:///u:p@h/token                       | https://***@h/token
        HTTP:/u:p@h/x                              | ***@h/x
        user:p/ss@host/token                       | ***@host/token
        htps://user:p/ss@host/token                | htps://***@host/token
        user:p?ss@host/token                       | ***@host/token
        user:p#ss@host/token                       | ***@host/token
        idp.example.com/token?api_key=k3y          | idp.example.com/token?***
        localhost:8080/token#client_secret=s3cr3t  | localhost:8080/token#***
        https://idp.example.com/token?a=1#b        | https://idp.example.com/token?***
        """)
    void userInformationIsRedacted(String value, String expected) {
        assertEquals(expected, EndpointUrlUtils.sanitize(value));
    }
}
