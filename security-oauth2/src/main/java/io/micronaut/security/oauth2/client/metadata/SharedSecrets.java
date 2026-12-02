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

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Finds shared secrets, and client authentication methods based on one, in a client metadata document. A document is
 * public, so it must not use them.
 *
 * <p>Both the document and the metadata read from it are checked. The metadata does not have all the properties, and a
 * JSON reader may choose another one of the values of a property which is repeated.</p>
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-4.1">OAuth Client ID Metadata Document, Section 4.1. Credential and Key Material Restrictions</a>
 * @since 5.6.0
 */
@Internal
final class SharedSecrets {

    private static final Set<String> FORBIDDEN_PROPERTIES = Set.of("client_secret", "client_secret_expires_at");

    /**
     * The registered methods are client_secret_basic, client_secret_post and client_secret_jwt.
     */
    private static final String METHOD_PREFIX = "client_secret_";
    private static final String METHOD = "token_endpoint_auth_method";
    private static final String METHODS = "token_endpoint_auth_methods_supported";
    private static final String JWKS = "jwks";
    private static final String KEYS = "keys";
    private static final String KEY_TYPE = "kty";
    private static final String SYMMETRIC = "oct";

    private SharedSecrets() {
    }

    /**
     * @param document A document whose types {@link ClientMetadataTypes} checked
     * @return Whether the document has a shared secret or an authentication method based on one, also in a language-tagged
     * variant of a property, such as {@code client_secret#fr} (see {@link PropertyVariants})
     */
    static boolean isPresent(JsonNode document) {
        return FORBIDDEN_PROPERTIES.stream().anyMatch(property -> !PropertyVariants.values(document, property).isEmpty())
            || PropertyVariants.values(document, METHOD).stream().anyMatch(method -> isForbiddenMethod(string(method)))
            || PropertyVariants.values(document, METHODS).stream().anyMatch(SharedSecrets::hasForbiddenMethod)
            || PropertyVariants.values(document, JWKS).stream().anyMatch(SharedSecrets::hasSymmetricKey);
    }

    /**
     * @param metadata The metadata
     * @return Whether the metadata has a symmetric key or an authentication method based on a shared secret
     */
    static boolean isPresent(ClientMetadata metadata) {
        return isForbiddenMethod(metadata.tokenEndpointAuthMethod())
            || hasForbiddenMethod(metadata.tokenEndpointAuthMethodsSupported())
            || metadata.jwks() != null && hasSymmetricKey(metadata.jwks());
    }

    private static boolean isForbiddenMethod(@Nullable String method) {
        return method != null && method.startsWith(METHOD_PREFIX);
    }

    private static boolean hasForbiddenMethod(@Nullable List<@Nullable String> methods) {
        return methods != null && methods.stream().anyMatch(SharedSecrets::isForbiddenMethod);
    }

    private static boolean hasForbiddenMethod(@Nullable JsonNode methods) {
        if (methods != null && methods.isArray()) {
            for (JsonNode method : methods.values()) {
                if (isForbiddenMethod(string(method))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasSymmetricKey(@Nullable JsonNode jwks) {
        JsonNode keys = jwks == null || !jwks.isObject() ? null : jwks.get(KEYS);
        if (keys != null && keys.isArray()) {
            for (JsonNode key : keys.values()) {
                if (key.isObject() && SYMMETRIC.equals(string(key.get(KEY_TYPE)))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasSymmetricKey(Map<String, @Nullable Object> jwks) {
        return jwks.get(KEYS) instanceof Collection<?> keys
            && keys.stream().anyMatch(key -> key instanceof Map<?, ?> jwk && SYMMETRIC.equals(jwk.get(KEY_TYPE)));
    }

    private static @Nullable String string(@Nullable JsonNode node) {
        return node != null && node.isString() ? node.getStringValue() : null;
    }
}
