/*
 * Copyright 2017-2023 original authors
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
package io.micronaut.security.token.jwt.signature.jwks;

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyType;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.core.annotation.Internal;
import org.jspecify.annotations.Nullable;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.security.token.jwt.signature.SignatureValidationConfiguration;
import io.micronaut.security.token.jwt.signature.SignatureValidationConfigurationProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Utility class to verify signatures with a {@link JWKSet}.
 */
@Internal
public final class JwksSignatureUtils {

    private static final Logger LOG = LoggerFactory.getLogger(JwksSignatureUtils.class);
    private static final int MAX_LOGGED_REJECTED_KEYS = 64;
    private static final Set<String> LOGGED_REJECTED_KEYS = ConcurrentHashMap.newKeySet();

    private JwksSignatureUtils() {

    }

    /**
     * Verify a signed JWT.
     *
     * @param jwkSet JSON Web Key Set
     * @param jwt the signed JWT
     * @param jwkValidator JWK Validator
     * @return whether the signed JWT is verified
     * @throws JOSEException exception when verifying the JWT
     */
    public static boolean verify(SignedJWT jwt, JWKSet jwkSet, JwkValidator jwkValidator) throws JOSEException {
        return verify(jwt, jwkSet, jwkValidator, null);
    }

    /**
     * Verify a signed JWT with the keys of the given type.
     *
     * @param jwt the signed JWT
     * @param jwkSet JSON Web Key Set
     * @param jwkValidator JWK Validator
     * @param keyType Key Type ({@code kty}) the verifying key must have, or {@code null} to consider keys of any type
     * @return whether the signed JWT is verified with a key of the key set whose type matches {@code keyType}
     * @throws JOSEException exception when verifying the JWT
     * @since 5.5.2
     */
    public static boolean verify(SignedJWT jwt, JWKSet jwkSet, JwkValidator jwkValidator, @Nullable KeyType keyType) throws JOSEException {
        List<JWK> matches = matches(jwt, jwkSet, keyType);
        if (LOG.isDebugEnabled()) {
            LOG.debug("Found {} matching JWKs", matches.size());
        }
        return CollectionUtils.isNotEmpty(matches) && verify(jwkValidator, matches, jwt);
    }

    /**
     * Verify a signed JWT with the keys of the given type which the signature validation policy allows. The policy is applied
     * before the keys reach the {@link JwkValidator}, so that it holds whichever validator is used.
     *
     * @param jwt the signed JWT
     * @param jwkSet JSON Web Key Set
     * @param jwkValidator JWK Validator
     * @param keyType Key Type ({@code kty}) the verifying key must have, or {@code null} to consider keys of any type
     * @param signatureValidationConfiguration Policy for the accepted algorithms and keys
     * @return whether the signed JWT is verified with an allowed key of the key set whose type matches {@code keyType}
     * @throws JOSEException exception when verifying the JWT
     * @since 5.6.0
     */
    public static boolean verify(SignedJWT jwt,
                                 JWKSet jwkSet,
                                 JwkValidator jwkValidator,
                                 @Nullable KeyType keyType,
                                 SignatureValidationConfiguration signatureValidationConfiguration) throws JOSEException {
        if (!signatureValidationConfiguration.isAlgorithmAllowed(jwt.getHeader().getAlgorithm())) {
            return false;
        }
        List<JWK> matches = new ArrayList<>(matches(jwt, jwkSet, keyType));
        matches.removeIf(jwk -> {
            if (signatureValidationConfiguration.isKeyAllowed(jwk)) {
                return false;
            }
            logRejectedKey(jwk, signatureValidationConfiguration);
            return true;
        });
        if (LOG.isDebugEnabled()) {
            LOG.debug("Found {} matching JWKs allowed by the signature validation policy", matches.size());
        }
        return !matches.isEmpty() && verify(jwkValidator, matches, jwt);
    }

    /**
     * Logs once per key, up to a bound, that the signature validation policy rejects a JSON Web Key. The keys come from a
     * configured JSON Web Key Set, not from the token, but a rejected key would otherwise be logged on every request.
     *
     * @param jwk The rejected key
     * @param signatureValidationConfiguration The policy which rejected it
     */
    static void logRejectedKey(JWK jwk, SignatureValidationConfiguration signatureValidationConfiguration) {
        if (!LOG.isWarnEnabled() || LOGGED_REJECTED_KEYS.size() >= MAX_LOGGED_REJECTED_KEYS) {
            return;
        }
        String description = jwk instanceof RSAKey rsaKey
            ? "RSA key " + jwk.getKeyID() + " (" + SignatureValidationConfiguration.rsaKeySize(rsaKey) + " bits)"
            : jwk.getKeyType() + " key " + jwk.getKeyID();
        if (LOGGED_REJECTED_KEYS.add(description)) {
            if (jwk instanceof RSAKey) {
                LOG.warn("JSON Web Key {} is not used to validate JWT signatures because RSA keys need at least {} bits ({}.minimum-rsa-key-size)",
                    description, signatureValidationConfiguration.getMinimumRsaKeySize(), SignatureValidationConfigurationProperties.PREFIX);
            } else {
                LOG.warn("JSON Web Key {} is not used to validate JWT signatures because the signature validation policy rejects it", description);
            }
        }
    }

    /**
     * Whether this signature configuration supports this algorithm.
     *
     * @param jwkSet JSON Web Key Set
     * @param algorithm the signature algorithm
     * @return whether this signature configuration supports this algorithm
     */
    public static boolean supports(JWSAlgorithm algorithm, JWKSet jwkSet) {
        return supports(algorithm, jwkSet.getKeys());
    }

    /**
     * Whether this signature configuration supports this algorithm.
     *
     * @param keys JSON Web Keys
     * @param algorithm the signature algorithm
     * @return whether this signature configuration supports this algorithm
     */
    public static boolean supports(JWSAlgorithm algorithm, List<JWK> keys) {
        return keys
            .stream()
            .map(JWK::getAlgorithm)
            .filter(Objects::nonNull)
            .anyMatch(algorithm::equals);
    }

    /**
     * @param jwkSet JSON Web Key Set
     * @return A message indicating the supported algorithms.
     */
    public static String supportedAlgorithmsMessage(JWKSet jwkSet) {
        return supportedAlgorithmsMessage(jwkSet.getKeys());
    }

    /**
     * @param keys JSON Web Keys
     * @return A message indicating the supported algorithms.
     */
    public static String supportedAlgorithmsMessage(List<JWK> keys) {
        return keys.stream()
            .map(JWK::getAlgorithm)
            .filter(Objects::nonNull)
            .map(Algorithm::getName)
            .distinct()
            .reduce((a, b) -> a + ", " + b)
            .map(s -> "Algorithms supported: " + s)
            .orElse("No algorithms are supported");
    }

    /**
     * returns true if any JWK match is able to verify the JWT signature.
     *
     * @param jwkValidator JWK Validator
     * @param matches A List of JSON Web key matches.
     * @param jwt A JWT to be verified.
     * @return true if the JWT signature could be verified.
     */
    public static boolean verify(JwkValidator jwkValidator, List<JWK> matches, SignedJWT jwt) {
        return matches.stream().anyMatch(jwk -> jwkValidator.validate(jwt, jwk));
    }

    /**
     * Calculates a list of JWK matches for a JWT.
     *
     * @param jwt A Signed JWT
     * @param jwkSet A JSON Web Key Set
     * @param keyType Key Type ({@code kty}) the keys must have, or {@code null} to match keys of any type
     * @return a List of JSON Web Keys
     */
    public static List<JWK> matches(SignedJWT jwt, @Nullable JWKSet jwkSet, @Nullable KeyType keyType) {
        List<JWK> matches = Collections.emptyList();
        if (jwkSet != null) {
            JWKMatcher.Builder builder = new JWKMatcher.Builder();
            if (keyType != null) {
                if (LOG.isDebugEnabled()) {
                    LOG.debug("Key Type: {}", keyType);
                }
                builder = builder.keyType(keyType);
            }
            String keyId = jwt.getHeader().getKeyID();
            if (LOG.isDebugEnabled()) {
                LOG.debug("JWT Key ID: {}", keyId);
            }
            if (LOG.isDebugEnabled()) {
                LOG.debug("JWK Set Key IDs: {}", jwkSet.getKeys().stream().map(JWK::getKeyID).collect(Collectors.joining(",")));
            }
            if (keyId != null) {
                builder = builder.keyID(keyId);
            }
            // A key published with an explicit alg is only used for that algorithm; keys without alg match any algorithm.
            builder = builder.algorithms(jwt.getHeader().getAlgorithm(), null);

            matches = new JWKSelector(builder.build()).select(jwkSet);
        }
        return matches;
    }
}
