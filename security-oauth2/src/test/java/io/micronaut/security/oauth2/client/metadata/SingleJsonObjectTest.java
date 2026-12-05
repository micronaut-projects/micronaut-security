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

class SingleJsonObjectTest {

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
    void isSingleObject(String text) {
        assertTrue(SingleJsonObject.isSingleObject(bytes(text)), text);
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
    void isNotSingleObject(String text) {
        assertFalse(SingleJsonObject.isSingleObject(bytes(text)), text);
    }

    @Test
    void anEscapedBackslashEndsBeforeTheQuotationMark() {
        assertFalse(SingleJsonObject.isSingleObject(bytes("{\"a\":\"\\\\\"}{}")));
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
