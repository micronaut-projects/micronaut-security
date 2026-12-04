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

import com.nimbusds.jose.JWSAlgorithm;
import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.security.token.jwt.config.JwtConfigurationProperties;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * {@link ConfigurationProperties} implementation of {@link SignatureValidationConfiguration}.
 *
 * @author Jonas Konrad
 * @since 5.6.0
 */
@ConfigurationProperties(SignatureValidationConfigurationProperties.PREFIX)
public class SignatureValidationConfigurationProperties implements SignatureValidationConfiguration {

    public static final String PREFIX = JwtConfigurationProperties.PREFIX + ".signature-validation";

    private static final Logger LOG = LoggerFactory.getLogger(SignatureValidationConfigurationProperties.class);

    private Set<String> allowedAlgorithms = Collections.emptySet();
    private int minimumRsaKeySize = DEFAULT_MINIMUM_RSA_KEY_SIZE;

    @Override
    @NonNull
    public Set<String> getAllowedAlgorithms() {
        return allowedAlgorithms;
    }

    /**
     * The JSON Web Signature algorithms ({@code alg} header, e.g. {@code RS256}, {@code ES384}) a JWT may be signed with. Tokens signed
     * with any other algorithm are rejected, whichever signature configuration or JSON Web Key would otherwise verify them. Since the
     * algorithm determines the elliptic curve, this also restricts the accepted curves. Default value: empty, which allows every algorithm a configured
     * signature or key supports. Names are case-sensitive; surrounding whitespace and blank entries are ignored.
     *
     * @param allowedAlgorithms The allowed algorithm names
     */
    public void setAllowedAlgorithms(@NonNull Set<String> allowedAlgorithms) {
        Set<String> algorithms = new LinkedHashSet<>();
        for (String algorithm : allowedAlgorithms) {
            // A comma-separated value from an environment variable or a properties file is split without trimming.
            String trimmed = algorithm == null ? "" : algorithm.trim();
            if (!trimmed.isEmpty()) {
                algorithms.add(trimmed);
            }
        }
        for (String algorithm : algorithms) {
            // Fails closed, but an unknown name such as a lowercase "rs256" otherwise only shows up as rejected tokens.
            if (JWSAlgorithm.parse(algorithm).getRequirement() == null && LOG.isWarnEnabled()) {
                LOG.warn("{}.allowed-algorithms lists '{}', which is not a known JWS algorithm name. Names are case-sensitive, for example RS256.",
                    PREFIX, algorithm);
            }
        }
        if (algorithms.isEmpty() && !allowedAlgorithms.isEmpty() && LOG.isWarnEnabled()) {
            LOG.warn("{}.allowed-algorithms only has blank entries, so every algorithm is allowed", PREFIX);
        }
        this.allowedAlgorithms = Collections.unmodifiableSet(algorithms);
    }

    @Override
    public int getMinimumRsaKeySize() {
        return minimumRsaKeySize;
    }

    /**
     * The minimum size in bits of an RSA key used to validate a JWT signature. Smaller keys from a JSON Web Key Set are ignored, and a
     * smaller RSASignatureConfiguration public key is not used and logged as an error. Default value: 2048.
     *
     * @param minimumRsaKeySize The minimum RSA key size in bits
     */
    public void setMinimumRsaKeySize(int minimumRsaKeySize) {
        this.minimumRsaKeySize = minimumRsaKeySize;
    }
}
