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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.security.token.jwt.signature.SignatureValidationConfiguration;
import io.micronaut.security.token.jwt.signature.SignatureValidationConfigurationProperties;
import io.micronaut.core.util.functional.ThrowingFunction;
import io.micronaut.core.util.functional.ThrowingSupplier;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Default implementation of {@link JwkValidator} which uses a JSON Web Signature (JWS) verifier.
 *
 * @author Sergio del Amo
 * @since 1.1.0
 */
@Singleton
public class DefaultJwkValidator implements JwkValidator {
    private static final Logger LOG = LoggerFactory.getLogger(DefaultJwkValidator.class);

    private static final int MAX_LOGGED_REJECTED_KEYS = 64;

    private final Set<String> loggedRejectedKeys = ConcurrentHashMap.newKeySet();
    private SignatureValidationConfiguration signatureValidationConfiguration;

    /**
     * Constructor which applies the default {@link SignatureValidationConfiguration} until the configured one is injected
     * through {@link #setSignatureValidationConfiguration(SignatureValidationConfiguration)}, which happens for a subclass bean
     * which uses this constructor too.
     * @deprecated Use {@link #DefaultJwkValidator(SignatureValidationConfiguration)} instead.
     */
    @Deprecated(since = "5.6.0", forRemoval = true)
    public DefaultJwkValidator() {
        this(new SignatureValidationConfigurationProperties());
    }

    /**
     * @param signatureValidationConfiguration Policy for the accepted algorithms and keys
     * @since 5.6.0
     */
    @Inject
    public DefaultJwkValidator(SignatureValidationConfiguration signatureValidationConfiguration) {
        this.signatureValidationConfiguration = signatureValidationConfiguration;
    }

    /**
     * Sets the policy for the accepted algorithms and keys. Dependency injection calls this method, so a subclass bean
     * which calls the deprecated no-argument constructor also applies the configured policy.
     *
     * @param signatureValidationConfiguration Policy for the accepted algorithms and keys
     * @since 5.6.0
     */
    @Inject
    public void setSignatureValidationConfiguration(SignatureValidationConfiguration signatureValidationConfiguration) {
        this.signatureValidationConfiguration = signatureValidationConfiguration;
    }

    @Override
    public boolean validate(SignedJWT jwt, JWK jwk) {
        if (!signatureValidationConfiguration.isAlgorithmAllowed(jwt.getHeader().getAlgorithm())) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("JWT signature algorithm {} is not allowed", jwt.getHeader().getAlgorithm());
            }
            return false;
        }
        if (!signatureValidationConfiguration.isKeyAllowed(jwk)) {
            logRejectedKey(jwk);
            return false;
        }
        Optional<JWSVerifier> verifier = getVerifier(jwk);
        if (verifier.isPresent()) {
            try {
                return jwt.verify(verifier.get());
            } catch (JOSEException e) {
                if (LOG.isDebugEnabled()) {
                    LOG.debug("JOSEException when verifying jwt", e);
                }
            }
        }
        return false;
    }

    private void logRejectedKey(JWK jwk) {
        if (!LOG.isWarnEnabled()) {
            return;
        }
        // The keys come from a configured JSON Web Key Set, not from the token, but a rejected key would otherwise be logged on every request.
        String description = jwk.getKeyType() + " key " + jwk.getKeyID() + " (" + jwk.size() + " bits)";
        if (loggedRejectedKeys.size() < MAX_LOGGED_REJECTED_KEYS && loggedRejectedKeys.add(description)) {
            LOG.warn("JSON Web Key {} is not used to validate JWT signatures because the signature validation policy rejects it; RSA keys need at least {} bits ({}.minimum-rsa-key-size)",
                description, signatureValidationConfiguration.getMinimumRsaKeySize(), SignatureValidationConfigurationProperties.PREFIX);
        }
    }

    /**
     *
     * @param jwk A JSON Web Key
     * @return JSON Web Signature (JWS) verifier for the given JSON Web Key.
     */
    protected Optional<JWSVerifier> getVerifier(JWK jwk) {
        if (jwk instanceof RSAKey) {
            RSAKey rsaKey = (RSAKey) jwk;
            return getVerifier(rsaKey::toRSAPublicKey, RSASSAVerifier::new);
        } else if (jwk instanceof ECKey) {
            ECKey ecKey = (ECKey) jwk;
            return getVerifier(ecKey::toECPublicKey, ECDSAVerifier::new);
        }
        return Optional.empty();
    }

    private <T, R extends JWSVerifier> Optional<R> getVerifier(ThrowingSupplier<T, JOSEException> supplier, ThrowingFunction<T, R, JOSEException> consumer) {
        T publicKey = null;
        try {
            publicKey = supplier.get();
        } catch (JOSEException e) {
            if (LOG.isErrorEnabled()) {
                LOG.error("JOSEException when retrieving public key", e);
            }
        }
        if (publicKey != null) {
            try {
                return Optional.of(consumer.apply(publicKey));
            } catch (JOSEException e) {
                if (LOG.isErrorEnabled()) {
                    LOG.error("JOSEException when instantiating the verifier", e);
                }
            }
        }

        return Optional.empty();
    }
}
