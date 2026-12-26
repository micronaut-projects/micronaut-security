/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.security.oauth2.client.metadata;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StrictJsonObjectTest {

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"a\":1}",
        " \t\r\n{\"a\":1} \t\r\n",
        "{\"a\":\"}{][\"}",
        "{\"a\":\"\\\"}\"}",
        "{\"a\":\"\\\\\"}",
        "{\"a\":\"é}ü\"}",
        "{\"a\":{\"b\":[1,{\"c\":[]}]},\"d\":[[],{}]}",
        "{}"
    })
    void isValid(String text) {
        assertTrue(StrictJsonObject.isValid(bytes(text)), text);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "",
        " \n",
        "[]",
        "null",
        "\"{}\"",
        "1",
        "x{}",
        "\uFEFF{}",
        "{}{}",
        "{} {\"a\":1}",
        "{}[]",
        "{}1",
        "{}\"x\"",
        "{}null",
        "{}true",
        "{},",
        "{}/* comment */",
        "{}// comment",
        "{}#",
        "{}\u00A0",
        "{}\f",
        "{\"a\":\"}\"}x",
        "{\"a\":\"\\\"}\"}x",
        "{\"a\":1",
        "{\"a\":\"\\\"}"
    })
    void isNotValid(String text) {
        assertFalse(StrictJsonObject.isValid(bytes(text)), text);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "0", "-0", "10", "-1.5", "0.0", "1e5", "1E+5", "1.25e-10", "123456789012345678901234567890",
        "true", "false", "null", "\"\"", "[]", "[ ]", "{ }", "[ 1 , 2 ]", "{ \"a\" : 1 , \"b\" : [ ] }",
        "\"\\\" \\\\ \\/ \\b \\f \\n \\r \\t \\u00e9 \\uD83D\\uDE00 \\uABCD\"", "\"\u007f \u2028 \uFEFF // ' \"",
        "{\"b\":1,\"b\":2}"
    })
    void acceptsValues(String value) {
        assertTrue(StrictJsonObject.isValid(bytes("{\"a\":" + value + "}")), value);
        assertTrue(StrictJsonObject.isValid(bytes("{\"a\":[\t" + value + "\r\n]}")), value);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "", "01", "-", "-01", "+1", ".5", "5.", "-.5", "1.e5", "1e", "1e+", "0x1", "1f", "1 2", "\u0661", "\uFF11", "1\u0661", "1.\u0661", "1e\uFF11", "\u0967", "NaN", "Infinity", "-Infinity",
        "True", "tru", "truex", "fals", "nul", "undefined", "x",
        "'a'", "\"a", "\"\\\"", "\"\\", "\"\\x\"", "\"\\'\"", "\"\\u00e\"", "\"\\u00eg\"", "\"\\u", "\"\\u00\uFF11\uFF11\"", "\"\t\"", "\"\n\"", "\"\u0000\"", "\"\u001f\"",
        "[", "[1", "[1,", "[1,]", "[,1]", "[,]", "[1,,2]", "[1 2]", "[1}", "]",
        "{", "{\"b\"", "{\"b\":", "{\"b\":}", "{\"b\":1", "{\"b\":1,}", "{,}", "{\"b\"}", "{\"b\" 1}", "{b:1}", "{'b':1}", "{1:1}", "{null:1}", "{\"b\":1 \"c\":2}", "{\"b\":1]", "}",
        "1/**/", "/**/1", "1//\n", "1#\n", "1\u00A0", "1\f", "1\u000B"
    })
    void rejectsWhatIsNotJson(String value) {
        assertFalse(StrictJsonObject.isValid(bytes("{\"a\":" + value + "}")), value);
        assertFalse(StrictJsonObject.isValid(bytes("{\"a\":" + value)), value);
    }

    @Test
    void limitsTheDepth() {
        int arrays = StrictJsonObject.MAX_DEPTH - 1;
        assertTrue(StrictJsonObject.isValid(bytes("{\"a\":" + "[".repeat(arrays) + "]".repeat(arrays) + "}")));
        assertFalse(StrictJsonObject.isValid(bytes("{\"a\":" + "[".repeat(arrays + 1) + "]".repeat(arrays + 1) + "}")));
        assertTrue(StrictJsonObject.isValid(bytes("{\"a\":".repeat(arrays) + "{}" + "}".repeat(arrays))));
        assertFalse(StrictJsonObject.isValid(bytes("{\"a\":".repeat(arrays + 1) + "{}" + "}".repeat(arrays + 1))));
        assertFalse(StrictJsonObject.isValid(bytes("{\"a\":" + "[".repeat(60_000))));
    }

    @Test
    void rejectsWhatIsNotUtf8() {
        assertFalse(StrictJsonObject.isValid("{\"a\":\"\u00e9\"}".getBytes(StandardCharsets.ISO_8859_1)));
        assertFalse(StrictJsonObject.isValid("{}".getBytes(StandardCharsets.UTF_16LE)));
        assertFalse(StrictJsonObject.isValid(new byte[] {'{', '"', (byte) 0xC0, (byte) 0x80, '"', ':', '1', '}'}));
        assertTrue(StrictJsonObject.isValid("{\"\u00e9\":\"\uD83D\uDE00\"}".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void anEscapedBackslashEndsBeforeTheQuotationMark() {
        assertFalse(StrictJsonObject.isValid(bytes("{\"a\":\"\\\\\"}{}")));
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
