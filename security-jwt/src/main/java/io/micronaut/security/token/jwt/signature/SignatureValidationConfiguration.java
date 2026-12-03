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
package io.micronaut.security.token.jwt.signature;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.security.Key;
import java.util.Set;

/**
 * Policy applied when validating the signature of a JSON Web Token (JWT), independently of which
 * {@link SignatureConfiguration} or JSON Web Key verifies it.
 *
 * @author Jonas Konrad
 * @since 5.6.0
 */
public interface SignatureValidationConfiguration {

    /**
     * The default minimum RSA modulus size in bits.
     */
    int DEFAULT_MINIMUM_RSA_KEY_SIZE = 2048;

    /**
     * @return The names of the JSON Web Signature (JWS) algorithms ({@code alg} header) a token may use, e.g. {@code RS256}.
     * An empty set allows every algorithm a configured signature or key supports.
     */
    @NonNull
    Set<String> getAllowedAlgorithms();

    /**
     * @return The minimum RSA modulus size in bits of a key used to validate a JWT signature.
     */
    int getMinimumRsaKeySize();

    /**
     * @param algorithm The algorithm of the JWS header
     * @return Whether the algorithm may be used to sign a JWT
     */
    default boolean isAlgorithmAllowed(@Nullable JWSAlgorithm algorithm) {
        if (algorithm == null) {
            return false;
        }
        Set<String> allowed = getAllowedAlgorithms();
        return allowed.isEmpty() || allowed.contains(algorithm.getName());
    }

    /**
     * Only the size of RSA keys is checked by default.
     *
     * @param key A key used to validate a JWT signature
     * @return Whether the key is strong enough according to this policy
     */
    default boolean isKeyAllowed(@NonNull Key key) {
        if (key instanceof java.security.interfaces.RSAKey rsaKey) {
            return rsaKey.getModulus().bitLength() >= getMinimumRsaKeySize();
        }
        return true;
    }

    /**
     * Only the size of RSA keys is checked by default. A key which cannot be converted to a Java public key is not rejected here,
     * because it cannot verify any signature anyway, and the verifier reports the conversion error.
     *
     * @param jwk A JSON Web Key used to validate a JWT signature
     * @return Whether the key is strong enough according to this policy
     */
    default boolean isKeyAllowed(@NonNull JWK jwk) {
        if (jwk instanceof RSAKey rsaKey) {
            // RSAKey#size() counts the bytes of the encoded modulus, which leading zero bytes would inflate.
            try {
                return isKeyAllowed(rsaKey.toRSAPublicKey());
            } catch (JOSEException e) {
                return true;
            }
        }
        return true;
    }
}
