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

import io.micronaut.core.annotation.Internal;

/**
 * Finds whether a JSON text is a single object. The JSON mapper reads the first value of a text and ignores what follows
 * it, so that a text with a second value would be read as its first value.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc8259#section-2">RFC 8259, Section 2. JSON Grammar</a>
 * @since 5.6.0
 */
@Internal
final class SingleJsonObject {

    private SingleJsonObject() {
    }

    /**
     * It finds where the object ends, outside of strings, and does not check the syntax inside it, which the JSON mapper does.
     *
     * @param text A JSON text, encoded in UTF-8
     * @return Whether the text is an object with only whitespace (space, horizontal tab, line feed or carriage return) before
     * and after it. A byte order mark, a comment or another value is not whitespace.
     */
    static boolean isSingleObject(byte[] text) {
        int index = skipWhitespace(text, 0);
        if (index == text.length || text[index] != '{') {
            return false;
        }
        int depth = 0;
        boolean inString = false;
        for (; index < text.length; index++) {
            byte current = text[index];
            if (inString) {
                if (current == '\\') {
                    // the escaped character, which may be a quotation mark
                    index++;
                } else if (current == '"') {
                    inString = false;
                }
            } else if (current == '"') {
                inString = true;
            } else if (current == '{' || current == '[') {
                depth++;
            } else if ((current == '}' || current == ']') && --depth == 0) {
                return skipWhitespace(text, index + 1) == text.length;
            }
        }
        return false;
    }

    private static int skipWhitespace(byte[] text, int from) {
        int index = from;
        while (index < text.length && isWhitespace(text[index])) {
            index++;
        }
        return index;
    }

    private static boolean isWhitespace(byte value) {
        return value == ' ' || value == '\t' || value == '\n' || value == '\r';
    }
}
