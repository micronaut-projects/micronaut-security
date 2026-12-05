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
package io.micronaut.security.oauth2.endpoint.token.request.password;

import com.nimbusds.jwt.JWT;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.context.ServerRequestContext;
import io.micronaut.security.authentication.AuthenticationRequest;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.authentication.provider.ReactiveAuthenticationProvider;
import io.micronaut.security.oauth2.client.OpenIdProviderMetadata;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.endpoint.SecureEndpoint;
import io.micronaut.security.oauth2.endpoint.token.request.TokenEndpointClient;
import io.micronaut.security.oauth2.endpoint.token.request.context.OpenIdPasswordTokenRequestContext;
import io.micronaut.security.oauth2.endpoint.token.response.JWTOpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import io.micronaut.security.oauth2.endpoint.token.response.ThrowableAuthenticationResponseAdapter;
import io.micronaut.security.oauth2.endpoint.token.response.validation.ReactiveOpenIdTokenResponseValidator;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.text.ParseException;
import java.util.function.Supplier;

/**
 * An {@link ReactiveAuthenticationProvider} that delegates to an OpenID provider using the
 * password grant flow.
 *
 * <p>A grant the token endpoint rejects with a 4xx response (for example {@code invalid_grant} for wrong credentials)
 * is an authentication failure. A transient 4xx response such as {@code 429 Too Many Requests}, a 5xx response, a
 * connection failure and the errors of the token response validation and of the {@link OpenIdAuthenticationMapper}
 * are propagated as errors.</p>
 *
 * @author Sergio del Amo
 * @since 4.8.0
 * @param <T> Request Context Type
 * @param <I> Authentication Request Identity Type
 * @param <S> Authentication Request Secret Type
 */
public class ReactiveOpenIdPasswordAuthenticationProvider<T, I, S> implements ReactiveAuthenticationProvider<T, I, S> {

    private final TokenEndpointClient tokenEndpointClient;
    private final SecureEndpoint secureEndpoint;
    private final OauthClientConfiguration clientConfiguration;
    private final OpenIdProviderMetadata openIdProviderMetadata;
    private final OpenIdAuthenticationMapper openIdAuthenticationMapper;
    private final ReactiveOpenIdTokenResponseValidator<JWT> tokenResponseValidator;

    /**
     * @param clientConfiguration        The client configuration
     * @param openIdProviderMetadata     The provider metadata
     * @param tokenEndpointClient        The token endpoint client
     * @param openIdAuthenticationMapper The user details mapper
     * @param tokenResponseValidator     The token response validator
     */
    public ReactiveOpenIdPasswordAuthenticationProvider(OauthClientConfiguration clientConfiguration,
                                                        OpenIdProviderMetadata openIdProviderMetadata,
                                                        TokenEndpointClient tokenEndpointClient,
                                                        OpenIdAuthenticationMapper openIdAuthenticationMapper,
                                                        ReactiveOpenIdTokenResponseValidator<JWT> tokenResponseValidator) {
        this.tokenEndpointClient = tokenEndpointClient;
        this.clientConfiguration = clientConfiguration;
        this.openIdProviderMetadata = openIdProviderMetadata;
        this.openIdAuthenticationMapper = openIdAuthenticationMapper;
        this.tokenResponseValidator = tokenResponseValidator;
        this.secureEndpoint = openIdProviderMetadata.tokenEndpoint();
    }

    @Override
    public Publisher<AuthenticationResponse> authenticate(T requestContext, AuthenticationRequest<I, S> authenticationRequest) {
        OpenIdPasswordTokenRequestContext openIdPasswordTokenRequestContext = new OpenIdPasswordTokenRequestContext(authenticationRequest, secureEndpoint, clientConfiguration);
        return Flux.from(tokenEndpointClient.sendRequest(openIdPasswordTokenRequestContext))
            .flatMap(openIdTokenResponse -> onTokenResponse(requestContext, openIdTokenResponse),
                t -> ThrowableAuthenticationResponseAdapter.onTokenRequestError(t, clientConfiguration), Mono::empty);
    }

    /**
     * Validates the ID token and maps it to an authentication response. When the request context is an
     * {@link HttpRequest}, it is bound to {@link ServerRequestContext} during the validation, so that the
     * {@link io.micronaut.security.token.jwt.validator.GenericJwtClaimsValidator} beans receive it.
     *
     * @param requestContext The request context
     * @param openIdTokenResponse The token endpoint response
     * @return The authentication response, or empty if the ID token is not valid
     */
    private Publisher<AuthenticationResponse> onTokenResponse(T requestContext, OpenIdTokenResponse openIdTokenResponse) {
        Supplier<Publisher<JWT>> validation = () -> tokenResponseValidator.validate(clientConfiguration, openIdProviderMetadata, openIdTokenResponse, null);
        Publisher<JWT> jwtPublisher = requestContext instanceof HttpRequest<?> request
            ? ServerRequestContext.with(request, validation)
            : validation.get();
        return Flux.from(jwtPublisher)
            .flatMap(jwt -> {
                try {
                    OpenIdClaims claims = new JWTOpenIdClaims(jwt.getJWTClaimsSet());
                    return openIdAuthenticationMapper.createAuthenticationResponse(clientConfiguration.getName(), openIdTokenResponse, claims, null);
                } catch (ParseException e) {
                    // Should never happen as validation succeeded
                    return Flux.error(e);
                }
            });
    }

}
