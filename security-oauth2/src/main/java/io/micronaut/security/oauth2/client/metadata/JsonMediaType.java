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
import org.jspecify.annotations.Nullable;

import java.util.Locale;

/**
 * Parses a {@code Content-Type} field value as one media type, with the grammar of RFC 9110, and tells whether it is
 * {@code application/json} or {@code application/*+json}. A value which is not exactly one media type, such as two of them
 * separated by a comma, is not JSON.
 *
 * <pre>
 * media-type = type "/" subtype parameters
 * parameters = *( OWS ";" OWS [ parameter ] )
 * parameter  = parameter-name "=" parameter-value
 * parameter-value = ( token / quoted-string )
 * </pre>
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9110#section-8.3.1">RFC 9110, Section 8.3.1. Media Type</a>
 * @since 5.6.0
 */
@Internal
final class JsonMediaType {

    private static final String TOKEN_SYMBOLS = "!#$%&'*+-.^_`|~";
    private static final String APPLICATION = "application";
    private static final String JSON = "json";
    private static final String JSON_SUFFIX = "+json";

    private final String value;
    private int position;

    private JsonMediaType(String value) {
        this.value = value;
    }

    /**
     * @param fieldValue The value of a {@code Content-Type} field
     * @return Whether it is one media type, {@code application/json} or {@code application/*+json}, with any parameters
     */
    static boolean isJson(String fieldValue) {
        return new JsonMediaType(fieldValue).parse();
    }

    private boolean parse() {
        String type = token();
        if (type == null || !consume('/')) {
            return false;
        }
        String subtype = token();
        if (subtype == null || !parameters()) {
            return false;
        }
        String lowerSubtype = subtype.toLowerCase(Locale.ENGLISH);
        return type.equalsIgnoreCase(APPLICATION)
            && (lowerSubtype.equals(JSON) || lowerSubtype.length() > JSON_SUFFIX.length() && lowerSubtype.endsWith(JSON_SUFFIX));
    }

    private boolean parameters() {
        while (true) {
            whitespace();
            if (position == value.length()) {
                return true;
            }
            if (!consume(';')) {
                return false;
            }
            whitespace();
            if (position == value.length() || value.charAt(position) == ';') {
                continue;
            }
            if (token() == null || !consume('=') || !parameterValue()) {
                return false;
            }
        }
    }

    private boolean parameterValue() {
        if (position < value.length() && value.charAt(position) == '"') {
            return quotedString();
        }
        return token() != null;
    }

    private boolean quotedString() {
        position++;
        while (position < value.length()) {
            char c = value.charAt(position++);
            if (c == '"') {
                return true;
            }
            if (c == '\\') {
                if (position == value.length() || !isQuotedPair(value.charAt(position))) {
                    return false;
                }
                position++;
            } else if (!isQuotedText(c)) {
                return false;
            }
        }
        return false;
    }

    private @Nullable String token() {
        int start = position;
        while (position < value.length() && isTokenChar(value.charAt(position))) {
            position++;
        }
        return position == start ? null : value.substring(start, position);
    }

    private boolean consume(char c) {
        if (position < value.length() && value.charAt(position) == c) {
            position++;
            return true;
        }
        return false;
    }

    private void whitespace() {
        while (position < value.length() && (value.charAt(position) == ' ' || value.charAt(position) == '\t')) {
            position++;
        }
    }

    private static boolean isTokenChar(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || TOKEN_SYMBOLS.indexOf(c) >= 0;
    }

    /**
     * qdtext = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text.
     */
    private static boolean isQuotedText(char c) {
        return c == '\t' || c == ' ' || c == 0x21 || c >= 0x23 && c <= 0x5B || c >= 0x5D && c <= 0x7E || c >= 0x80 && c <= 0xFF;
    }

    /**
     * quoted-pair = "\\" ( HTAB / SP / VCHAR / obs-text ).
     */
    private static boolean isQuotedPair(char c) {
        return c == '\t' || c >= 0x20 && c <= 0x7E || c >= 0x80 && c <= 0xFF;
    }
}
