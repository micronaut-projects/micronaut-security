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
package io.micronaut.security.oauth2.endpoint.token.request.password;

import com.nimbusds.jwt.JWT;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.context.ServerRequestContext;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.authentication.UsernamePasswordCredentials;
import io.micronaut.security.oauth2.client.OpenIdProviderMetadata;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.endpoint.token.request.TokenEndpointClient;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import io.micronaut.security.oauth2.endpoint.token.response.validation.ReactiveOpenIdTokenResponseValidator;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The ID token returned by the password grant is validated with the login request bound to
 * {@link ServerRequestContext}, even when the token response arrives on a thread where no request is bound.
 */
class ReactiveOpenIdPasswordAuthenticationProviderRequestBindingTest {

    private final List<HttpRequest<?>> boundRequests = new ArrayList<>();

    @Test
    void idTokenIsValidatedWithTheLoginRequestBound() {
        HttpRequest<?> loginRequest = HttpRequest.POST("/login", "");
        assertTrue(authenticate(loginRequest).isEmpty());
        assertEquals(1, boundRequests.size());
        assertSame(loginRequest, boundRequests.getFirst());
    }

    @Test
    void idTokenIsValidatedWithoutARequestWhenTheRequestContextIsNotAnHttpRequest() {
        assertTrue(authenticate("not-an-http-request").isEmpty());
        assertEquals(1, boundRequests.size());
        assertNull(boundRequests.getFirst());
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private <T> List<AuthenticationResponse> authenticate(T requestContext) {
        TokenEndpointClient tokenEndpointClient = mock(TokenEndpointClient.class);
        when(tokenEndpointClient.sendRequest(any())).thenReturn((Publisher) Mono.just(new OpenIdTokenResponse()));
        ReactiveOpenIdTokenResponseValidator<JWT> validator = (configuration, metadata, tokenResponse, nonce) -> {
            boundRequests.add(ServerRequestContext.currentRequest().orElse(null));
            return Mono.empty();
        };
        ReactiveOpenIdPasswordAuthenticationProvider<T, String, String> provider = new ReactiveOpenIdPasswordAuthenticationProvider<>(
            mock(OauthClientConfiguration.class),
            mock(OpenIdProviderMetadata.class),
            tokenEndpointClient,
            mock(OpenIdAuthenticationMapper.class),
            validator);
        return Flux.from(provider.authenticate(requestContext, new UsernamePasswordCredentials("sherlock", "not-a-secret-fixture")))
            .collectList()
            .block();
    }
}
