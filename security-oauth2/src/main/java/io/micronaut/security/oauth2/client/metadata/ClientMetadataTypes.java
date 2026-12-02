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
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Checks the JSON types of a client metadata document. Deserialization is lenient: it turns numbers and arrays of one
 * element into strings, so that another reader of the document could see another {@code client_id}.
 *
 * @since 5.6.0
 */
@Internal
final class ClientMetadataTypes {

    private static final List<String> STRINGS = List.of("client_id", "client_name", "client_uri",
        "logo_uri", "scope", "tos_uri", "policy_uri", "jwks_uri", "software_id", "software_version",
        "software_statement");
    private static final List<String> STRING_ARRAYS = List.of("redirect_uris", "grant_types", "response_types", "contacts");

    /**
     * Omitting both means the method {@code none} (Section 5 of the draft), so {@code null} is not a valid value of either.
     */
    private static final String AUTH_METHOD = "token_endpoint_auth_method";
    private static final String AUTH_METHODS_SUPPORTED = "token_endpoint_auth_methods_supported";
    private static final String JWKS = "jwks";

    private ClientMetadataTypes() {
    }

    /**
     * @param document The document
     * @return Whether the document is an object whose known properties have the type they are defined with, or are
     * {@code null}. The authentication method properties must not be {@code null}: they are either absent or have their type.
     */
    static boolean areValid(JsonNode document) {
        return document.isObject()
            && STRINGS.stream().map(document::get).allMatch(ClientMetadataTypes::isStringOrNull)
            && STRING_ARRAYS.stream().map(document::get).allMatch(ClientMetadataTypes::isStringArrayOrNull)
            && isObjectOrNull(document.get(JWKS))
            && isAbsentOrString(document.get(AUTH_METHOD))
            && isAbsentOrStringArray(document.get(AUTH_METHODS_SUPPORTED));
    }

    private static boolean isAbsentOrString(@Nullable JsonNode node) {
        return node == null || node.isString();
    }

    private static boolean isAbsentOrStringArray(@Nullable JsonNode node) {
        return node == null || node.isArray() && isStringArrayOrNull(node);
    }

    private static boolean isStringOrNull(@Nullable JsonNode node) {
        return isNull(node) || node.isString();
    }

    private static boolean isObjectOrNull(@Nullable JsonNode node) {
        return isNull(node) || node.isObject();
    }

    private static boolean isStringArrayOrNull(@Nullable JsonNode node) {
        if (isNull(node)) {
            return true;
        }
        if (!node.isArray()) {
            return false;
        }
        for (JsonNode element : node.values()) {
            if (!element.isString()) {
                return false;
            }
        }
        return true;
    }

    private static boolean isNull(@Nullable JsonNode node) {
        return node == null || node.isNull();
    }
}
