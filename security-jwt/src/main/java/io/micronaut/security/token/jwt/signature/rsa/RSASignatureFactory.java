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
package io.micronaut.security.token.jwt.signature.rsa;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.context.annotation.EachBean;
import io.micronaut.context.annotation.Factory;
import io.micronaut.core.annotation.Internal;
import io.micronaut.security.token.jwt.signature.SignatureConfiguration;
import io.micronaut.security.token.jwt.signature.SignatureValidationConfiguration;
import io.micronaut.security.token.jwt.signature.SignatureValidationConfigurationProperties;
import jakarta.inject.Inject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.interfaces.RSAPublicKey;

/**
 * Creates {@link SignatureConfiguration} for each {@link RSASignatureConfiguration} bean.
 *
 * @author Sergio del Amo
 * @since 1.0
 */
@Factory
public class RSASignatureFactory {
    private static final Logger LOG = LoggerFactory.getLogger(RSASignatureFactory.class);

    private SignatureValidationConfiguration signatureValidationConfiguration;
    private final boolean defaultSignatureValidationConfiguration;

    /**
     * Constructor which applies the default {@link SignatureValidationConfiguration}. When dependency injection creates a subclass
     * bean which uses this constructor, it replaces the default with the configured policy through
     * {@link #injectSignatureValidationConfiguration(SignatureValidationConfiguration)}.
     *
     * @deprecated Use {@link #RSASignatureFactory(SignatureValidationConfiguration)} instead.
     */
    @Deprecated(since = "5.6.0", forRemoval = true)
    public RSASignatureFactory() {
        this.signatureValidationConfiguration = new SignatureValidationConfigurationProperties();
        this.defaultSignatureValidationConfiguration = true;
    }

    /**
     * @param signatureValidationConfiguration Policy for the accepted keys
     * @since 5.6.0
     */
    @Inject
    public RSASignatureFactory(SignatureValidationConfiguration signatureValidationConfiguration) {
        this.signatureValidationConfiguration = signatureValidationConfiguration;
        this.defaultSignatureValidationConfiguration = false;
    }

    /**
     * Called by dependency injection. Replaces the default policy of an instance created with the deprecated no-argument
     * constructor by the configured one. A policy passed to {@link #RSASignatureFactory(SignatureValidationConfiguration)} is kept.
     *
     * @param signatureValidationConfiguration The configured policy for the accepted keys
     * @since 5.6.0
     */
    @Inject
    @Internal
    public final void injectSignatureValidationConfiguration(SignatureValidationConfiguration signatureValidationConfiguration) {
        if (defaultSignatureValidationConfiguration) {
            this.signatureValidationConfiguration = signatureValidationConfiguration;
        }
    }

    /**
     * Creates {@link SignatureConfiguration} for each {@link RSASignatureConfiguration} bean. The public key is read once. If it is
     * missing or smaller than {@link SignatureValidationConfiguration#getMinimumRsaKeySize()}, an error is logged and the returned
     * signature configuration rejects every token, so that the key is never used while the application keeps serving requests.
     *
     * @param configuration {@link RSASignatureConfiguration} bean.
     * @return The {@link SignatureConfiguration}
     */
    @EachBean(RSASignatureConfiguration.class)
    public SignatureConfiguration signatureConfiguration(RSASignatureConfiguration configuration) {
        RSAPublicKey publicKey = configuration.getPublicKey();
        if (publicKey == null) {
            LOG.error("The RSA signature configuration {} has no public key, so it rejects every JWT", configuration.getClass().getName());
            return new RejectingSignature("The RSA signature configuration has no public key");
        }
        if (!signatureValidationConfiguration.isKeyAllowed(publicKey)) {
            String message = "The RSA public key has " + publicKey.getModulus().bitLength() + " bits, less than the minimum of "
                + signatureValidationConfiguration.getMinimumRsaKeySize() + " bits set by "
                + SignatureValidationConfigurationProperties.PREFIX + ".minimum-rsa-key-size";
            LOG.error("{}, so the RSA signature configuration {} rejects every JWT", message, configuration.getClass().getName());
            return new RejectingSignature(message);
        }
        return new RSASignature(() -> publicKey);
    }

    /**
     * Signature configuration for a key the policy does not allow. It verifies nothing. An empty list of signature configurations
     * must be avoided, because unsigned tokens are accepted when no signature configuration exists.
     *
     * @param reason Why the key is rejected
     */
    private record RejectingSignature(String reason) implements SignatureConfiguration {
        @Override
        public String supportedAlgorithmsMessage() {
            return reason;
        }

        @Override
        public boolean supports(JWSAlgorithm algorithm) {
            return false;
        }

        @Override
        public boolean verify(SignedJWT jwt) {
            return false;
        }
    }
}
