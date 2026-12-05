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
package io.micronaut.security.oauth2.endpoint.token.response.validation;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.JWT;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.oauth2.client.DefaultOpenIdProviderMetadata;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import io.micronaut.security.oauth2.mock.MockOpenIdProvider;
import io.micronaut.security.token.jwt.signature.jwks.DefaultJwkValidator;
import io.micronaut.security.token.jwt.signature.jwks.JwkValidator;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The mock provider advertises only RS256 in {@code id_token_signing_alg_values_supported}, and publishes an RSA key without
 * {@code alg}, so a PS256 signature made with that key is cryptographically valid but uses an algorithm the provider does not advertise.
 */
class DefaultReactiveOpenIdTokenResponseValidatorSigningAlgorithmTest {
    private static final String CLIENT_ID = "relying-party";
    private static final String NONCE = "nonce-sent-in-the-authorization-request";

    private static MockOpenIdProvider provider;

    @BeforeAll
    static void start() {
        provider = MockOpenIdProvider.start();
    }

    @AfterAll
    static void stop() {
        provider.close();
    }

    @Test
    void idTokenSignedWithAdvertisedAlgorithmIsValid() {
        try (EmbeddedServer server = server(Map.of())) {
            assertTrue(validate(server, JWSAlgorithm.RS256).isPresent());
        }
    }

    @Test
    void idTokenSignedWithAlgorithmTheProviderDoesNotAdvertiseIsRejected() {
        try (EmbeddedServer server = server(Map.of())) {
            assertTrue(validate(server, JWSAlgorithm.PS256).isEmpty());
        }
    }

    @Test
    void enforcementCanBeDisabledPerClient() {
        try (EmbeddedServer server = server(Map.of("micronaut.security.oauth2.clients.auth.openid.enforce-id-token-signing-algorithms", false))) {
            assertTrue(validate(server, JWSAlgorithm.PS256).isPresent());
        }
    }

    @Test
    void globalAllowedAlgorithmsApplyToIdTokens() {
        try (EmbeddedServer server = server(Map.of("micronaut.security.token.jwt.signature-validation.allowed-algorithms", "PS256,ES384"))) {
            assertTrue(validate(server, JWSAlgorithm.RS256).isEmpty());
        }
    }

    @Test
    void globalAllowedAlgorithmsApplyToIdTokensWhenTheJwkValidatorIsReplaced() {
        try (EmbeddedServer server = server(Map.of(
            "spec.name", "DefaultReactiveOpenIdTokenResponseValidatorSigningAlgorithmTest.replaced",
            "micronaut.security.token.jwt.signature-validation.allowed-algorithms", "PS256,ES384"))) {
            assertTrue(server.getApplicationContext().getBean(JwkValidator.class) instanceof PolicyUnawareJwkValidator);
            assertTrue(validate(server, JWSAlgorithm.RS256).isEmpty());
        }
        try (EmbeddedServer server = server(Map.of("spec.name", "DefaultReactiveOpenIdTokenResponseValidatorSigningAlgorithmTest.replaced"))) {
            assertTrue(validate(server, JWSAlgorithm.RS256).isPresent());
        }
    }

    @Test
    void minimumRsaKeySizeAppliesToIdTokensWhenTheJwkValidatorIsReplaced() {
        // The mock provider's key has 2048 bits.
        try (EmbeddedServer server = server(Map.of(
            "spec.name", "DefaultReactiveOpenIdTokenResponseValidatorSigningAlgorithmTest.replaced",
            "micronaut.security.token.jwt.signature-validation.minimum-rsa-key-size", 3072))) {
            assertTrue(server.getApplicationContext().getBean(JwkValidator.class) instanceof PolicyUnawareJwkValidator);
            assertTrue(validate(server, JWSAlgorithm.RS256).isEmpty());
        }
        try (EmbeddedServer server = server(Map.of(
            "spec.name", "DefaultReactiveOpenIdTokenResponseValidatorSigningAlgorithmTest.replaced",
            "micronaut.security.token.jwt.signature-validation.minimum-rsa-key-size", 2048))) {
            assertTrue(validate(server, JWSAlgorithm.RS256).isPresent());
        }
    }

    private static EmbeddedServer server(Map<String, Object> extra) {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "micronaut.security.authentication", "cookie",
            "micronaut.security.token.jwt.signatures.secret.generator.secret", "pleaseChangeThisSecretForANewOne",
            "micronaut.security.oauth2.clients.auth.client-id", CLIENT_ID,
            "micronaut.security.oauth2.clients.auth.client-secret", "not-a-real-secret",
            "micronaut.security.oauth2.clients.auth.openid.issuer", provider.getIssuer()));
        properties.putAll(extra);
        return ApplicationContext.run(EmbeddedServer.class, properties);
    }

    @SuppressWarnings("unchecked")
    private static Optional<JWT> validate(EmbeddedServer server, JWSAlgorithm algorithm) {
        String idToken = provider.signedJwt(algorithm, claims -> claims.subject("sherlock").audience(CLIENT_ID).claim("nonce", NONCE));
        ApplicationContext context = server.getApplicationContext();
        ReactiveOpenIdTokenResponseValidator<JWT> validator = context.getBean(ReactiveOpenIdTokenResponseValidator.class);
        OauthClientConfiguration clientConfiguration = context.getBean(OauthClientConfiguration.class, Qualifiers.byName("auth"));
        DefaultOpenIdProviderMetadata metadata = context.getBean(DefaultOpenIdProviderMetadata.class, Qualifiers.byName("auth"));
        OpenIdTokenResponse response = new OpenIdTokenResponse();
        response.setAccessToken("access-token");
        response.setTokenType("bearer");
        response.setIdToken(idToken);
        return Mono.from(validator.validate(clientConfiguration, metadata, response, NONCE)).blockOptional();
    }

    /**
     * Verifies with the JWK alone, ignoring the signature validation policy.
     */
    @Singleton
    @Replaces(DefaultJwkValidator.class)
    @Requires(property = "spec.name", value = "DefaultReactiveOpenIdTokenResponseValidatorSigningAlgorithmTest.replaced")
    static class PolicyUnawareJwkValidator implements JwkValidator {
        @Override
        public boolean validate(SignedJWT jwt, JWK jwk) {
            try {
                return jwk instanceof RSAKey rsaKey && jwt.verify(new RSASSAVerifier(rsaKey));
            } catch (JOSEException e) {
                return false;
            }
        }
    }
}
