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
import java.util.Map;
import java.util.Set;

/**
 * Checks the keys of a client metadata document, which is public: it must not contain private key material, and must not
 * have both {@code jwks} and {@code jwks_uri}. A symmetric key, of type {@code oct}, is reported by {@link SharedSecrets},
 * which is checked first.
 *
 * <p>Both the document and the metadata read from it are checked, as a JSON reader may choose another one of the values of
 * a property which is repeated.</p>
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-4.1">OAuth Client ID Metadata Document, Section 4.1. Credential and Key Material Restrictions</a>
 * @since 5.6.0
 */
@Internal
final class KeyMaterial {

    /**
     * The members of the IANA JSON Web Key Parameters registry whose information class is private: those of RSA keys (RFC
     * 7518, Section 6.3.2), of EC and OKP keys (RFC 7518, Section 6.2.2, and RFC 8037, Section 2), of symmetric keys (RFC
     * 7518, Section 6.4.1) and of AKP keys (RFC 9964, Section 3). A key with any of them is rejected, whatever its value
     * and its type.
     *
     * @see <a href="https://www.iana.org/assignments/jose/jose.xhtml#web-key-parameters">JSON Web Key Parameters</a>
     */
    private static final Set<String> PRIVATE_MEMBERS = Set.of("d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv");
    private static final String JWKS = "jwks";
    private static final String JWKS_URI = "jwks_uri";
    private static final String KEYS = "keys";

    private KeyMaterial() {
    }

    /**
     * @param document A document whose types {@link ClientMetadataTypes} checked
     * @return Whether a key of {@code jwks}, or of a language-tagged variant of it such as {@code jwks#fr} (see
     * {@link PropertyVariants}), has private key material
     */
    static boolean hasPrivateKey(JsonNode document) {
        return PropertyVariants.values(document, JWKS).stream().anyMatch(KeyMaterial::hasPrivateKeyInJwkSet);
    }

    private static boolean hasPrivateKeyInJwkSet(JsonNode jwks) {
        JsonNode keys = jwks.isObject() ? jwks.get(KEYS) : null;
        if (keys != null && keys.isArray()) {
            for (JsonNode key : keys.values()) {
                if (key.isObject() && PRIVATE_MEMBERS.stream().anyMatch(member -> key.get(member) != null)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @param metadata The metadata
     * @return Whether a key of {@code jwks} has private key material
     */
    static boolean hasPrivateKey(ClientMetadata metadata) {
        Map<String, @Nullable Object> jwks = metadata.jwks();
        return jwks != null && jwks.get(KEYS) instanceof Collection<?> keys
            && keys.stream().anyMatch(key -> key instanceof Map<?, ?> jwk && PRIVATE_MEMBERS.stream().anyMatch(jwk::containsKey));
    }

    /**
     * @param document The document
     * @param metadata The metadata read from the document
     * @return Whether both {@code jwks} and {@code jwks_uri} are present, and not {@code null}
     */
    static boolean hasBothKeySources(JsonNode document, ClientMetadata metadata) {
        return isPresent(document.get(JWKS)) && isPresent(document.get(JWKS_URI))
            || metadata.jwks() != null && metadata.jwksUri() != null;
    }

    private static boolean isPresent(@Nullable JsonNode node) {
        return node != null && !node.isNull();
    }
}
