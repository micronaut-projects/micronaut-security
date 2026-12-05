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

import io.micronaut.context.annotation.Requires;
//tag::imports[]
import io.micronaut.http.HttpRequest;
import io.micronaut.security.oauth2.endpoint.token.response.validation.ReactiveOpenIdTokenResponseValidator;
import io.micronaut.security.token.Claims;
import io.micronaut.security.token.jwt.validator.GenericJwtClaimsValidator;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Set;
//end::imports[]

/**
 * The kind of validator reported in issue #2362, aware of the ID token validation attribute. The token-validation
 * page of the user guide includes it.
 */
@Requires(property = "spec.name", value = OpenIdIdTokenValidationMarkerTest.APP)
@Requires(property = OpenIdIdTokenValidationMarkerTest.MODE_PROPERTY, value = "cookie")
//tag::clazz[]
@Singleton
class IssuerAllowlistValidator implements GenericJwtClaimsValidator<HttpRequest<?>> {
    private static final Set<String> ALLOWED_ISSUERS = Set.of("my-app", "https://trusted.example.com");

    @Override
    public boolean validate(@NonNull Claims claims, @Nullable HttpRequest<?> request) {
        boolean idTokenOfLogin = request != null
                && request.getAttribute(ReactiveOpenIdTokenResponseValidator.ID_TOKEN_VALIDATION_ATTRIBUTE)
                        .filter(Boolean.TRUE::equals)
                        .isPresent();
        if (idTokenOfLogin) {
            return true; // the OpenID provider's ID token; OpenIdClaimsValidator beans validate its issuer unless claims-validation.issuer is false
        }
        return ALLOWED_ISSUERS.contains(claims.get(Claims.ISSUER));
    }
}
//end::clazz[]
