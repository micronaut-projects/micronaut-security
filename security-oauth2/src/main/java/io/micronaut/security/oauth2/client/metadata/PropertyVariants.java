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
import io.micronaut.json.tree.JsonNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Finds a property of a client metadata document and its language-tagged variants, such as {@code client_name#fr} (RFC
 * 7591, Section 2.2). RFC 7591 tags only human-readable values, but a variant of another property, such as
 * {@code client_secret#fr}, is checked like the property: a reader which drops the tag would get a value the checks reject.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7591#section-2.2">RFC 7591, Section 2.2. Human-Readable Client Metadata</a>
 * @since 5.6.0
 */
@Internal
final class PropertyVariants {

    private static final char LANGUAGE_TAG_SEPARATOR = '#';

    private PropertyVariants() {
    }

    /**
     * @param document A JSON object
     * @param name The name of a property
     * @return The values of the property and of its variants, whose name is the name of the property followed by {@code #}
     */
    static List<JsonNode> values(JsonNode document, String name) {
        List<JsonNode> values = new ArrayList<>();
        for (Map.Entry<String, JsonNode> entry : document.entries()) {
            String key = entry.getKey();
            if (key.startsWith(name) && (key.length() == name.length() || key.charAt(name.length()) == LANGUAGE_TAG_SEPARATOR)) {
                values.add(entry.getValue());
            }
        }
        return values;
    }
}
