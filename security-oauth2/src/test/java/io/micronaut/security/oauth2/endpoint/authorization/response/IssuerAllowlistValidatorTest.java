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
package io.micronaut.security.oauth2.endpoint.authorization.response;

import com.nimbusds.jwt.JWTClaimsSet;
import io.micronaut.http.HttpRequest;
import io.micronaut.security.oauth2.endpoint.token.response.JWTOpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.validation.ReactiveOpenIdTokenResponseValidator;
import io.micronaut.security.token.Claims;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The issuer allowlist sample of the user guide steps aside only for the attribute value {@link Boolean#TRUE}, and
 * fails closed otherwise.
 */
class IssuerAllowlistValidatorTest {
    private static final String MARKER = ReactiveOpenIdTokenResponseValidator.ID_TOKEN_VALIDATION_ATTRIBUTE;
    private static final Claims FOREIGN = new JWTOpenIdClaims(new JWTClaimsSet.Builder().issuer("https://foreign.example.com").build());
    private static final Claims TRUSTED = new JWTOpenIdClaims(new JWTClaimsSet.Builder().issuer("https://trusted.example.com").build());

    private final IssuerAllowlistValidator validator = new IssuerAllowlistValidator();

    @Test
    void attributeTrueAcceptsTheIdToken() {
        assertTrue(validator.validate(FOREIGN, HttpRequest.GET("/").setAttribute(MARKER, Boolean.TRUE)));
    }

    @Test
    void attributeConvertibleToTrueIsNotTrusted() {
        assertFalse(validator.validate(FOREIGN, HttpRequest.GET("/").setAttribute(MARKER, "true")));
    }

    @Test
    void attributeFalseOrAbsentAppliesTheAllowlist() {
        assertFalse(validator.validate(FOREIGN, HttpRequest.GET("/").setAttribute(MARKER, Boolean.FALSE)));
        assertFalse(validator.validate(FOREIGN, HttpRequest.GET("/")));
        assertTrue(validator.validate(TRUSTED, HttpRequest.GET("/")));
    }

    @Test
    void nullRequestAppliesTheAllowlist() {
        assertFalse(validator.validate(FOREIGN, null));
        assertTrue(validator.validate(TRUSTED, null));
    }
}
