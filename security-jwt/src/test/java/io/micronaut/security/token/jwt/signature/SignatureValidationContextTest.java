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
package io.micronaut.security.token.jwt.signature;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.security.token.jwt.signature.jwks.DefaultJwkValidator;
import io.micronaut.security.token.jwt.signature.jwks.JwkValidator;
import io.micronaut.security.token.jwt.signature.rsa.RSASignatureConfiguration;
import io.micronaut.security.token.jwt.signature.rsa.RSASignatureFactory;
import io.micronaut.security.token.jwt.validator.JsonWebTokenSignatureValidator;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SignatureValidationContextTest {

    private static final KeyPair KEY_PAIR_1024 = rsaKeyPair(1024);

    private static KeyPair rsaKeyPair(int bits) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(bits);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void staticRsaPublicKeySmallerThanTheMinimumIsNotUsed() throws Exception {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", "SignatureValidationContextTest.weakRsa"))) {
            assertTrue(context.getBeansOfType(SignatureConfiguration.class).stream().noneMatch(s -> s.supports(JWSAlgorithm.RS256)));
            assertFalse(context.getBean(JsonWebTokenSignatureValidator.class).validateSignature(signedWithWeakKey()));
        }
    }

    @Test
    void staticRsaPublicKeySmallerThanTheDefaultMinimumIsAcceptedWhenTheMinimumIsLowered() throws Exception {
        try (ApplicationContext context = ApplicationContext.run(Map.of(
            "spec.name", "SignatureValidationContextTest.weakRsa",
            "micronaut.security.token.jwt.signature-validation.minimum-rsa-key-size", 1024))) {
            assertTrue(context.getBeansOfType(SignatureConfiguration.class).stream().anyMatch(s -> s.supports(JWSAlgorithm.RS256)));
            assertTrue(context.getBean(JsonWebTokenSignatureValidator.class).validateSignature(signedWithWeakKey()));
        }
    }

    @Test
    void subclassPassingItsOwnPolicyKeepsIt() throws Exception {
        try (ApplicationContext context = ApplicationContext.run(Map.of(
            "spec.name", "SignatureValidationContextTest.strictSubclass",
            "micronaut.security.token.jwt.signature-validation.minimum-rsa-key-size", 1024))) {
            JwkValidator validator = context.getBean(JwkValidator.class);
            assertInstanceOf(StrictJwkValidator.class, validator);
            RSAKey jwk = new RSAKey.Builder((RSAPublicKey) KEY_PAIR_1024.getPublic()).build();
            assertFalse(validator.validate(signedWithWeakKey(), jwk));
        }
    }

    @Test
    void rsaSignatureFactorySubclassOverridingTheFactoryMethodCreatesOneSignaturePerConfiguration() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", "SignatureValidationContextTest.factorySubclass"))) {
            assertEquals(1, context.getBeansOfType(SignatureConfiguration.class).size());
            assertInstanceOf(MarkerSignature.class, context.getBeansOfType(SignatureConfiguration.class).iterator().next());
        }
    }

    private static SignedJWT signedWithWeakKey() throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), new JWTClaimsSet.Builder().subject("sherlock").build());
        jwt.sign(new RSASSASigner((RSAPrivateKey) KEY_PAIR_1024.getPrivate(), true));
        return SignedJWT.parse(jwt.serialize());
    }

    @Test
    void allowedAlgorithmsFromACommaSeparatedValueAreTrimmed() {
        try (ApplicationContext context = ApplicationContext.run(Map.of(
            "micronaut.security.token.jwt.signature-validation.allowed-algorithms", "HS512, RS256 ,"))) {
            assertEquals(Set.of("HS512", "RS256"), context.getBean(SignatureValidationConfiguration.class).getAllowedAlgorithms());
        }
        try (ApplicationContext context = ApplicationContext.run(Map.of(
            "micronaut.security.token.jwt.signature-validation.allowed-algorithms", ""))) {
            SignatureValidationConfiguration policy = context.getBean(SignatureValidationConfiguration.class);
            assertEquals(Set.of(), policy.getAllowedAlgorithms());
            assertTrue(policy.isAlgorithmAllowed(JWSAlgorithm.RS256));
        }
    }

    @Test
    void subclassUsingTheDeprecatedConstructorAppliesTheConfiguredPolicy() throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), new JWTClaimsSet.Builder().subject("sherlock").build());
        jwt.sign(new RSASSASigner((RSAPrivateKey) KEY_PAIR_1024.getPrivate(), true));
        RSAKey jwk = new RSAKey.Builder((RSAPublicKey) KEY_PAIR_1024.getPublic()).build();

        try (ApplicationContext context = ApplicationContext.run(Map.of(
            "spec.name", "SignatureValidationContextTest.subclass",
            "micronaut.security.token.jwt.signature-validation.minimum-rsa-key-size", 1024))) {
            JwkValidator validator = context.getBean(JwkValidator.class);
            assertInstanceOf(LegacyJwkValidator.class, validator);
            assertTrue(validator.validate(SignedJWT.parse(jwt.serialize()), jwk));
        }
        try (ApplicationContext context = ApplicationContext.run(Map.of(
            "spec.name", "SignatureValidationContextTest.subclass",
            "micronaut.security.token.jwt.signature-validation.allowed-algorithms", "ES384",
            "micronaut.security.token.jwt.signature-validation.minimum-rsa-key-size", 1024))) {
            assertFalse(context.getBean(JwkValidator.class).validate(SignedJWT.parse(jwt.serialize()), jwk));
        }
    }

    @Singleton
    @Named("weak")
    @Requires(property = "spec.name", value = "SignatureValidationContextTest.weakRsa")
    static class WeakRsaSignatureConfiguration implements RSASignatureConfiguration {
        @Override
        public RSAPublicKey getPublicKey() {
            return (RSAPublicKey) KEY_PAIR_1024.getPublic();
        }
    }

    @Singleton
    @Replaces(DefaultJwkValidator.class)
    @Requires(property = "spec.name", value = "SignatureValidationContextTest.strictSubclass")
    static class StrictJwkValidator extends DefaultJwkValidator {
        StrictJwkValidator() {
            super(strictPolicy());
        }

        private static SignatureValidationConfiguration strictPolicy() {
            SignatureValidationConfigurationProperties policy = new SignatureValidationConfigurationProperties();
            policy.setMinimumRsaKeySize(4096);
            return policy;
        }
    }

    @Singleton
    @Named("weak")
    @Requires(property = "spec.name", value = "SignatureValidationContextTest.factorySubclass")
    static class FactorySubclassRsaSignatureConfiguration implements RSASignatureConfiguration {
        @Override
        public RSAPublicKey getPublicKey() {
            return (RSAPublicKey) KEY_PAIR_1024.getPublic();
        }
    }

    @Factory
    @Replaces(RSASignatureFactory.class)
    @Requires(property = "spec.name", value = "SignatureValidationContextTest.factorySubclass")
    @SuppressWarnings("removal")
    static class MarkerRsaSignatureFactory extends RSASignatureFactory {
        @Override
        public SignatureConfiguration signatureConfiguration(RSASignatureConfiguration configuration) {
            return new MarkerSignature();
        }
    }

    static class MarkerSignature implements SignatureConfiguration {
        @Override
        public String supportedAlgorithmsMessage() {
            return "none";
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

    @Singleton
    @Replaces(DefaultJwkValidator.class)
    @Requires(property = "spec.name", value = "SignatureValidationContextTest.subclass")
    @SuppressWarnings("removal")
    static class LegacyJwkValidator extends DefaultJwkValidator {
    }
}
