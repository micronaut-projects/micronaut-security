/*
 * Copyright 2017-2026 original authors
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
package io.micronaut.security.oauth2.grants;

import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.NonNull;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.security.oauth2.client.ClientPassword;
import io.micronaut.security.endpoints.TokenRefreshRequest;
import io.micronaut.security.errors.IssuingAnAccessTokenErrorCode;
import io.micronaut.security.errors.OauthErrorResponseException;
import io.micronaut.security.handlers.LoginHandler;
import io.micronaut.security.token.cookie.RefreshTokenCookieConfiguration;
import io.micronaut.security.token.cookie.RefreshTokenCookieConfigurationProperties;
import io.micronaut.security.token.refresh.RefreshTokenPersistence;
import io.micronaut.security.token.validator.RefreshTokenValidator;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.util.Optional;

/**
 * {@link ReactiveGrantTypeHandler} of the OAuth 2.0 refresh token grant.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-6">RFC 6749 - Refreshing an Access Token</a>
 */
@Named(RefreshTokenGrantTypeHandler.GRANT_TYPE_REFRESH_TOKEN_TYPE)
@Requires(beans = { RefreshTokenPersistence.class, RefreshTokenValidator.class, RefreshTokenCookieConfiguration.class, LoginHandler.class })
@Singleton
public class RefreshTokenGrantTypeHandler implements ReactiveGrantTypeHandler {
    public static final String GRANT_TYPE_REFRESH_TOKEN_TYPE = "refresh_token";
    private final RefreshTokenPersistence refreshTokenPersistence;
    private final RefreshTokenValidator refreshTokenValidator;
    private final RefreshTokenCookieConfiguration refreshTokenCookieConfiguration;
    private final LoginHandler<HttpRequest<?>, MutableHttpResponse<?>> loginHandler;

    public RefreshTokenGrantTypeHandler(RefreshTokenPersistence refreshTokenPersistence,
                                        RefreshTokenValidator refreshTokenValidator,
                                        RefreshTokenCookieConfiguration refreshTokenCookieConfiguration,
                                        LoginHandler<HttpRequest<?>, MutableHttpResponse<?>> loginHandler) {
        this.refreshTokenPersistence = refreshTokenPersistence;
        this.refreshTokenValidator = refreshTokenValidator;
        this.refreshTokenCookieConfiguration = refreshTokenCookieConfiguration;
        this.loginHandler = loginHandler;
    }

    @Override
    public String getName() {
        return GRANT_TYPE_REFRESH_TOKEN_TYPE;
    }

    /**
     * Handles a request whose refresh token is sent in a cookie.
     *
     * @param request The current request
     * @return A response with a new access token
     */
    @SingleResult
    public Publisher<HttpResponse<?>> handle(HttpRequest<?> request) {
        String refreshToken = resolveRefreshToken(null, refreshCookieValue(request, refreshTokenCookieConfiguration));
        return createResponse(request, refreshToken);
    }

    @Override
    @SingleResult
    public Publisher<HttpResponse<?>> handle(HttpRequest<?> request, AccessTokenRequest body, @Nullable ClientPassword clientPassword) {
        TokenRefreshRequest tokenRefreshRequest = null;
        if (body == null) {
            Object grantTypeObject = body.get(GrantTypeHandler.GRANT_TYPE);
            Object refreshTokenObject = body.get(TokenRefreshRequest.GRANT_TYPE_REFRESH_TOKEN);
            if (grantTypeObject != null && refreshTokenObject != null) {
                tokenRefreshRequest = new TokenRefreshRequest(grantTypeObject.toString(), refreshTokenObject.toString());
            }
        }
        String refreshToken = resolveRefreshToken(tokenRefreshRequest, refreshCookieValue(request, refreshTokenCookieConfiguration));
        return createResponse(request, refreshToken);
    }

    @SingleResult
    private Publisher<HttpResponse<?>> createResponse(HttpRequest<?> request, String refreshToken) {
        Optional<String> validRefreshToken = refreshTokenValidator.validate(refreshToken);
        if (!validRefreshToken.isPresent()) {
            throw new OauthErrorResponseException(IssuingAnAccessTokenErrorCode.INVALID_GRANT, "Refresh token is invalid", null);
        }
        return Mono.from(refreshTokenPersistence.getAuthentication(validRefreshToken.get()))
                .map(authentication -> loginHandler.loginRefresh(authentication, refreshToken, request));
    }

    @Nullable
    static String refreshCookieValue(HttpRequest<?> request, @Nullable RefreshTokenCookieConfiguration refreshTokenCookieConfiguration) {
        String cookieRefreshName = refreshTokenCookieConfiguration != null
            ? refreshTokenCookieConfiguration.getCookieName()
            : RefreshTokenCookieConfigurationProperties.DEFAULT_COOKIENAME;
        return request.getCookies().findCookie(cookieRefreshName)
            .map(Cookie::getValue)
            .orElse(null);
    }

    @NonNull
    private String resolveRefreshToken(TokenRefreshRequest tokenRefreshRequest, String cookieRefreshToken) {
        String refreshToken = null;
        if (tokenRefreshRequest != null) {
            if (StringUtils.isEmpty(tokenRefreshRequest.getGrantType()) || StringUtils.isEmpty(tokenRefreshRequest.getRefreshToken())) {
                throw new OauthErrorResponseException(IssuingAnAccessTokenErrorCode.INVALID_REQUEST, "refresh_token and grant_type are required", null);
            }
            if (!tokenRefreshRequest.getGrantType().equals(TokenRefreshRequest.GRANT_TYPE_REFRESH_TOKEN)) {
                throw new OauthErrorResponseException(IssuingAnAccessTokenErrorCode.UNSUPPORTED_GRANT_TYPE, "grant_type must be refresh_token", null);
            }
            refreshToken = tokenRefreshRequest.getRefreshToken();
        } else if (cookieRefreshToken != null) {
            refreshToken = cookieRefreshToken;
        } else {
            throw new OauthErrorResponseException(IssuingAnAccessTokenErrorCode.INVALID_REQUEST, "refresh_token and grant_type are required", null);
        }
        if (StringUtils.isEmpty(refreshToken)) {
            throw new OauthErrorResponseException(IssuingAnAccessTokenErrorCode.INVALID_REQUEST, "refresh_token is required", null);
        }
        return refreshToken;
    }
}
