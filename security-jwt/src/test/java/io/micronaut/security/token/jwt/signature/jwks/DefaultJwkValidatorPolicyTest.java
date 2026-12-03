/*
 * Copyright 2026 original authors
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

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.security.token.jwt.signature.SignatureValidationConfigurationProperties;
import io.micronaut.security.token.jwt.signature.rsa.RSASignatureFactory;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultJwkValidatorPolicyTest {

    private static KeyPair rsaKeyPair(int bits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits);
        return generator.generateKeyPair();
    }

    private static SignedJWT rsaSigned(KeyPair keyPair, JWSAlgorithm algorithm) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader(algorithm), new JWTClaimsSet.Builder().subject("sherlock").build());
        // RSASSASigner refuses keys under 2048 bits unless explicitly allowed
        jwt.sign(new RSASSASigner((RSAPrivateKey) keyPair.getPrivate(), true));
        return SignedJWT.parse(jwt.serialize());
    }

    private static RSAKey jwk(KeyPair keyPair) {
        return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic()).build();
    }

    private static SignatureValidationConfigurationProperties policy(Set<String> allowedAlgorithms, int minimumRsaKeySize) {
        SignatureValidationConfigurationProperties properties = new SignatureValidationConfigurationProperties();
        properties.setAllowedAlgorithms(allowedAlgorithms);
        properties.setMinimumRsaKeySize(minimumRsaKeySize);
        return properties;
    }

    @Test
    void rsaKeysSmallerThan2048BitsAreRejectedByDefault() throws Exception {
        DefaultJwkValidator validator = new DefaultJwkValidator(new SignatureValidationConfigurationProperties());
        KeyPair weak = rsaKeyPair(1024);
        assertFalse(validator.validate(rsaSigned(weak, JWSAlgorithm.RS256), jwk(weak)));

        KeyPair strong = rsaKeyPair(2048);
        assertTrue(validator.validate(rsaSigned(strong, JWSAlgorithm.RS256), jwk(strong)));
    }

    @Test
    void minimumRsaKeySizeIsConfigurable() throws Exception {
        KeyPair keyPair = rsaKeyPair(2048);
        SignedJWT jwt = rsaSigned(keyPair, JWSAlgorithm.RS256);
        assertFalse(new DefaultJwkValidator(policy(Set.of(), 3072)).validate(jwt, jwk(keyPair)));

        KeyPair weak = rsaKeyPair(1024);
        assertTrue(new DefaultJwkValidator(policy(Set.of(), 1024)).validate(rsaSigned(weak, JWSAlgorithm.RS256), jwk(weak)));
    }

    @Test
    void leadingZeroBytesInTheModulusDoNotInflateTheKeySize() throws Exception {
        KeyPair weak = rsaKeyPair(1024);
        RSAKey published = jwk(weak);
        byte[] modulus = published.getModulus().decode();
        byte[] padded = new byte[256];
        System.arraycopy(modulus, 0, padded, padded.length - modulus.length, modulus.length);
        RSAKey paddedKey = new RSAKey.Builder(Base64URL.encode(padded), published.getPublicExponent()).build();
        DefaultJwkValidator validator = new DefaultJwkValidator(new SignatureValidationConfigurationProperties());
        assertFalse(validator.validate(rsaSigned(weak, JWSAlgorithm.RS256), paddedKey));
    }

    @Test
    void algorithmsOutsideTheAllowListAreRejected() throws Exception {
        KeyPair keyPair = rsaKeyPair(2048);
        DefaultJwkValidator validator = new DefaultJwkValidator(policy(Set.of("PS256", "ES384"), 2048));
        assertFalse(validator.validate(rsaSigned(keyPair, JWSAlgorithm.RS256), jwk(keyPair)));
        assertTrue(validator.validate(rsaSigned(keyPair, JWSAlgorithm.PS256), jwk(keyPair)));

        // The algorithm fixes the curve, so the allow-list also restricts curves.
        ECKey p256 = new ECKeyGenerator(Curve.P_256).generate();
        SignedJWT es256 = new SignedJWT(new JWSHeader(JWSAlgorithm.ES256), new JWTClaimsSet.Builder().subject("sherlock").build());
        es256.sign(new ECDSASigner(p256));
        assertFalse(validator.validate(SignedJWT.parse(es256.serialize()), p256.toPublicJWK()));

        ECKey p384 = new ECKeyGenerator(Curve.P_384).generate();
        SignedJWT es384 = new SignedJWT(new JWSHeader(JWSAlgorithm.ES384), new JWTClaimsSet.Builder().subject("sherlock").build());
        es384.sign(new ECDSASigner(p384));
        assertTrue(validator.validate(SignedJWT.parse(es384.serialize()), p384.toPublicJWK()));
    }

    @Test
    void staticRsaPublicKeySmallerThanTheMinimumFailsAtStartup() throws Exception {
        RSAPublicKey weak = (RSAPublicKey) rsaKeyPair(1024).getPublic();
        RSAPublicKey strong = (RSAPublicKey) rsaKeyPair(2048).getPublic();
        RSASignatureFactory factory = new RSASignatureFactory();
        SignatureValidationConfigurationProperties defaults = new SignatureValidationConfigurationProperties();
        assertThrows(ConfigurationException.class, () -> factory.signatureConfiguration(() -> weak, defaults));
        assertDoesNotThrow(() -> factory.signatureConfiguration(() -> strong, defaults));
        assertDoesNotThrow(() -> factory.signatureConfiguration(() -> weak, policy(Set.of(), 1024)));
    }
}
