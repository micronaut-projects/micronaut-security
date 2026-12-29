package io.micronaut.security.oauth2.client.metadata;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonMediaTypeTest {

    @ParameterizedTest
    @ValueSource(strings = {
        "application/json",
        "APPLICATION/JSON",
        "application/client-metadata+json",
        "application/x+JSON",
        "application/json;charset=utf-8",
        "application/json ; charset=utf-8",
        "application/json;\tcharset=utf-8",
        "application/json; charset=\"utf-8\"",
        "application/json; profile=\"a,b;c\"",
        "application/json; profile=\"say \\\"hi\\\"\"",
        "application/json; a=b; c=d",
        "application/json;",
        "application/json;;a=b",
        "application/json; a=b ;"
    })
    void acceptsOneJsonMediaType(String value) {
        assertTrue(JsonMediaType.isJson(value), value);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "",
        "application",
        "application/",
        "/json",
        "application/+json",
        "application/json-seq",
        "application/jsonx",
        "application/x-json",
        "text/json",
        "text/vnd.x+json",
        "application /json",
        "application/ json",
        "application/json x",
        "application/json, text/html",
        "application/x, text/y+json",
        "text/html, application/json",
        "application/json,application/json",
        "application/json; charset",
        "application/json; charset=",
        "application/json; =utf-8",
        "application/json; charset=utf 8",
        "application/json; charset=\"utf-8",
        "application/json; a=\"b\"c",
        "application/json; a=\"\\",
        "application/json; a=\"\u0001\"",
        "application/json; a=\"\\\u0001\"",
        "application/json; a=b, c/d",
        "application/x,+json",
        "application/json;a=b,c",
        "application/json,",
        "application/js\u00f6n",
        "application/json\u0000"
    })
    void rejectsAnythingElse(String value) {
        assertFalse(JsonMediaType.isJson(value), value);
    }
}
