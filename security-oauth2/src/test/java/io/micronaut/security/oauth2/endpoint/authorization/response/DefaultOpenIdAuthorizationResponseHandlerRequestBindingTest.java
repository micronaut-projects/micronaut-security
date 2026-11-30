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

import com.nimbusds.jwt.JWT;
import io.micronaut.context.BeanContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.context.ServerRequestContext;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.client.OpenIdProviderMetadata;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.endpoint.SecureEndpoint;
import io.micronaut.security.oauth2.endpoint.token.request.TokenEndpointClient;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import io.micronaut.security.oauth2.endpoint.token.response.validation.ReactiveOpenIdTokenResponseValidator;
import io.micronaut.security.oauth2.url.OauthRouteUrlBuilder;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The ID token is validated with the callback request bound to {@link ServerRequestContext}, even when the token
 * response arrives on a thread where no request is bound.
 */
class DefaultOpenIdAuthorizationResponseHandlerRequestBindingTest {

    @Test
    @SuppressWarnings({"unchecked", "rawtypes"})
    void idTokenIsValidatedWithTheCallbackRequestBound() {
        HttpRequest<?> callbackRequest = HttpRequest.POST("/oauth/callback/auth", "");
        OpenIdAuthorizationResponse authorizationResponse = mock(OpenIdAuthorizationResponse.class);
        when(authorizationResponse.getCallbackRequest()).thenReturn((HttpRequest) callbackRequest);
        when(authorizationResponse.getNonce()).thenReturn("nonce-fixture");
        TokenEndpointClient tokenEndpointClient = mock(TokenEndpointClient.class);
        when(tokenEndpointClient.sendRequest(any())).thenReturn((Publisher) Mono.just(new OpenIdTokenResponse()));
        OauthClientConfiguration clientConfiguration = mock(OauthClientConfiguration.class);
        when(clientConfiguration.getName()).thenReturn("auth");
        List<HttpRequest<?>> boundRequests = new CopyOnWriteArrayList<>();
        ReactiveOpenIdTokenResponseValidator<JWT> validator = (configuration, metadata, tokenResponse, nonce) -> {
            boundRequests.add(ServerRequestContext.currentRequest().orElse(null));
            return Mono.empty();
        };
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            DefaultOpenIdAuthorizationResponseHandler<?> handler = new DefaultOpenIdAuthorizationResponseHandler<>(validator,
                mock(BeanContext.class),
                tokenEndpointClient,
                mock(OauthRouteUrlBuilder.class),
                null,
                null,
                executor);
            List<AuthenticationResponse> responses = Flux.from(handler.handle(authorizationResponse,
                clientConfiguration,
                mock(OpenIdProviderMetadata.class),
                mock(OpenIdAuthenticationMapper.class),
                mock(SecureEndpoint.class))).collectList().block();
            assertTrue(responses.isEmpty(), "an ID token which fails validation produces no authentication response");
        } finally {
            executor.shutdownNow();
        }
        assertEquals(1, boundRequests.size());
        assertSame(callbackRequest, boundRequests.getFirst());
    }
}
