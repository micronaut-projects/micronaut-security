/*
 * Copyright 2017-2024 original authors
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

import io.micronaut.context.annotation.DefaultImplementation;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.security.oauth2.client.OpenIdProviderMetadata;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import org.reactivestreams.Publisher;

/**
 * Validates an OpenID token response.
 *
 * @author Sergio del Amo
 * @since 4.8.0
 * @param <T> token
 */
@DefaultImplementation(DefaultReactiveOpenIdTokenResponseValidator.class)
public interface ReactiveOpenIdTokenResponseValidator<T> {

    /**
     * Name of the request attribute which marks the validation of the ID token returned by the token endpoint of an
     * OpenID provider during a login, in the authorization code and password grant flows. In the password grant, the
     * request is the one which carries the credentials: the login request or any request authenticated with HTTP Basic.
     * The attribute tells which token is validated, not which endpoint was called.
     * <p>
     * While the {@link io.micronaut.security.token.jwt.validator.GenericJwtClaimsValidator} beans validate that ID
     * token, the request passed to them carries this attribute with the value {@link Boolean#TRUE}. A validator meant
     * for the credentials of incoming requests can read it from its {@code request} argument and accept the ID token,
     * whose issuer the {@link OpenIdClaimsValidator} beans validate while OpenID issuer validation is enabled (the
     * default). With {@code micronaut.security.oauth2.openid.claims-validation.issuer=false}, nothing else checks the
     * issuer of the ID token, so such a validator must not accept it only because of this attribute. The attribute is removed once those validators
     * have run, and it is never set when a token is validated as the credential of a request, including an ID token
     * sent as the credential with {@code micronaut.security.authentication=idtoken}.
     * <p>
     * Custom implementations of this interface should set and remove the attribute in the same way.
     *
     * @since 5.5.4
     */
    String ID_TOKEN_VALIDATION_ATTRIBUTE = "micronaut.security.oauth2.ID_TOKEN_VALIDATION";

    /**
     * @param clientConfiguration The OAuth 2.0 client configuration
     * @param openIdProviderMetadata The OpenID provider metadata
     * @param openIdTokenResponse ID Token Access Token response
     * @param nonce The persisted nonce value
     * @return A non-empty publisher if the ID Token access response is considered valid
     */
    @SingleResult
    @NonNull
    Publisher<T> validate(@NonNull OauthClientConfiguration clientConfiguration,
                          @NonNull OpenIdProviderMetadata openIdProviderMetadata,
                          @NonNull OpenIdTokenResponse openIdTokenResponse,
                          @Nullable String nonce);
}
