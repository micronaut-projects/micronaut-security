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

import io.micronaut.context.annotation.EachBean;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.security.token.jwt.signature.SignatureConfiguration;
import io.micronaut.security.token.jwt.signature.SignatureValidationConfiguration;
import io.micronaut.security.token.jwt.signature.SignatureValidationConfigurationProperties;

import java.security.interfaces.RSAPublicKey;

/**
 * Creates {@link SignatureConfiguration} for each {@link RSASignatureConfiguration} bean.
 *
 * @author Sergio del Amo
 * @since 1.0
 */
@Factory
public class RSASignatureFactory {

    /**
     * Creates the {@link SignatureConfiguration} for an {@link RSASignatureConfiguration} whose key
     * {@link #signatureConfiguration(RSASignatureConfiguration, SignatureValidationConfiguration)} has already checked.
     * Override this method to customize the signature configuration.
     *
     * @param configuration {@link RSASignatureConfiguration} bean.
     * @return The {@link SignatureConfiguration}
     */
    public SignatureConfiguration signatureConfiguration(RSASignatureConfiguration configuration) {
        return new RSASignature(configuration);
    }

    /**
     * Creates {@link SignatureConfiguration} for each {@link RSASignatureConfiguration} bean. A key which is too small fails the creation of
     * the signature configurations, which happens when they are first needed rather than at startup, because the
     * {@link RSASignatureConfiguration} beans may depend on beans which only become available later.
     *
     * @param configuration {@link RSASignatureConfiguration} bean.
     * @param signatureValidationConfiguration Policy for the accepted keys
     * @return The {@link SignatureConfiguration}
     * @throws ConfigurationException if the public key is smaller than {@link SignatureValidationConfiguration#getMinimumRsaKeySize()}
     * @since 5.6.0
     */
    @EachBean(RSASignatureConfiguration.class)
    public SignatureConfiguration signatureConfiguration(RSASignatureConfiguration configuration,
                                                         SignatureValidationConfiguration signatureValidationConfiguration) {
        RSAPublicKey publicKey = configuration.getPublicKey();
        if (publicKey != null && !signatureValidationConfiguration.isKeyAllowed(publicKey)) {
            throw new ConfigurationException("The RSA public key has " + publicKey.getModulus().bitLength()
                + " bits, less than the minimum of " + signatureValidationConfiguration.getMinimumRsaKeySize()
                + " bits set by " + SignatureValidationConfigurationProperties.PREFIX + ".minimum-rsa-key-size");
        }
        return signatureConfiguration(configuration);
    }
}
