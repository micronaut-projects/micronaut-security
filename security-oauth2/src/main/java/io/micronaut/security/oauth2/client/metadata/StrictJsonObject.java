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

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks that a text is a single JSON object, with the grammar of RFC 8259 and nothing else. The JSON mapper is the one of
 * the application, whose settings may accept extensions of JSON, and which ignores what follows the first value. So the
 * syntax is checked here, whatever those settings are.
 *
 * <p>Names which are repeated are accepted, as RFC 8259 does.</p>
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc8259">RFC 8259. The JavaScript Object Notation (JSON) Data Interchange Format</a>
 * @since 5.6.0
 */
@Internal
final class StrictJsonObject {

    /**
     * The maximum depth of nested objects and arrays, which RFC 8259, Section 9, allows to limit. A client metadata
     * document needs five: an array of a JWK, such as {@code x5c}, in the {@code keys} of {@code jwks}.
     */
    static final int MAX_DEPTH = 64;

    /**
     * Without {@link Pattern#UNICODE_CHARACTER_CLASS}, {@code \\d} matches only the ASCII digits, as the grammar does.
     */
    private static final Pattern NUMBER = Pattern.compile("-?(?:0|[1-9]\\d*+)(?:\\.\\d++)?(?:[eE][+-]?\\d++)?");
    private static final String ESCAPES = "\"\\/bfnrt";
    private static final int HEX_RADIX = 16;
    private static final int HEX_DIGITS = 4;
    private static final char FIRST_UNESCAPED = ' ';

    private final String text;
    private final Matcher numberMatcher;
    private int position;

    private StrictJsonObject(String text) {
        this.text = text;
        this.numberMatcher = NUMBER.matcher(text);
    }

    /**
     * @param text A text
     * @return Whether it is UTF-8 and a JSON object, with only whitespace (space, horizontal tab, line feed or carriage
     * return) before and after it. A byte order mark is not whitespace.
     */
    static boolean isValid(byte[] text) {
        try {
            return new StrictJsonObject(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(text)).toString()).isObject();
        } catch (CharacterCodingException _) {
            return false;
        }
    }

    private boolean isObject() {
        skipWhitespace();
        if (!accept('{') || !members(1)) {
            return false;
        }
        skipWhitespace();
        return position == text.length();
    }

    private boolean value(int depth) {
        if (position == text.length()) {
            return false;
        }
        return switch (text.charAt(position)) {
            case '{' -> depth < MAX_DEPTH && accept('{') && members(depth + 1);
            case '[' -> depth < MAX_DEPTH && accept('[') && elements(depth + 1);
            case '"' -> string();
            case 't' -> literal("true");
            case 'f' -> literal("false");
            case 'n' -> literal("null");
            default -> number();
        };
    }

    /**
     * The rest of an object, after its opening bracket.
     */
    private boolean members(int depth) {
        skipWhitespace();
        if (accept('}')) {
            return true;
        }
        do {
            skipWhitespace();
            if (!string()) {
                return false;
            }
            skipWhitespace();
            if (!accept(':')) {
                return false;
            }
            skipWhitespace();
            if (!value(depth)) {
                return false;
            }
            skipWhitespace();
        } while (accept(','));
        return accept('}');
    }

    /**
     * The rest of an array, after its opening bracket.
     */
    private boolean elements(int depth) {
        skipWhitespace();
        if (accept(']')) {
            return true;
        }
        do {
            skipWhitespace();
            if (!value(depth)) {
                return false;
            }
            skipWhitespace();
        } while (accept(','));
        return accept(']');
    }

    private boolean string() {
        if (!accept('"')) {
            return false;
        }
        while (position < text.length()) {
            char current = text.charAt(position++);
            if (current == '"') {
                return true;
            }
            if (current < FIRST_UNESCAPED || current == '\\' && !escape()) {
                return false;
            }
        }
        return false;
    }

    /**
     * The rest of an escape sequence, after the backslash.
     */
    private boolean escape() {
        if (accept('u')) {
            int end = position + HEX_DIGITS;
            while (position < end) {
                if (position == text.length() || !isHexDigit(text.charAt(position))) {
                    return false;
                }
                position++;
            }
            return true;
        }
        return position < text.length() && ESCAPES.indexOf(text.charAt(position++)) != -1;
    }

    /**
     * Only ASCII characters, unlike {@link Character#digit(char, int)}.
     */
    private static boolean isHexDigit(char value) {
        return value <= 'f' && Character.digit(value, HEX_RADIX) != -1;
    }

    private boolean number() {
        if (!numberMatcher.region(position, text.length()).lookingAt()) {
            return false;
        }
        position = numberMatcher.end();
        return true;
    }

    private boolean literal(String literal) {
        if (!text.startsWith(literal, position)) {
            return false;
        }
        position += literal.length();
        return true;
    }

    private boolean accept(char expected) {
        if (position < text.length() && text.charAt(position) == expected) {
            position++;
            return true;
        }
        return false;
    }

    private void skipWhitespace() {
        while (position < text.length() && isWhitespace(text.charAt(position))) {
            position++;
        }
    }

    private static boolean isWhitespace(char value) {
        return value == ' ' || value == '\t' || value == '\n' || value == '\r';
    }
}
