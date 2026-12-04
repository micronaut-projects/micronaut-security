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
package io.micronaut.security.endpoints;

import io.micronaut.context.annotation.Requires;
import io.micronaut.security.token.refresh.RefreshTokenGrantTypeHandler;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.async.publisher.Publishers;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.CookieValue;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.errors.IssuingAnAccessTokenErrorCode;
import io.micronaut.security.errors.OauthErrorResponseException;
import io.micronaut.security.handlers.LoginHandler;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.security.token.cookie.RefreshTokenCookieConfiguration;
import io.micronaut.security.token.cookie.RefreshTokenCookieConfigurationProperties;
import io.micronaut.security.token.refresh.RefreshTokenPersistence;
import io.micronaut.security.token.validator.RefreshTokenValidator;

import java.util.Map;
import java.util.Optional;

import jakarta.inject.Inject;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import static io.micronaut.security.endpoints.TokenRefreshRequest.GRANT_TYPE;
import static io.micronaut.security.endpoints.TokenRefreshRequest.GRANT_TYPE_REFRESH_TOKEN;


/**
 *
 * A controller that handles token refresh.
 * @see <a href="https://tools.ietf.org/html/rfc6749#section-6">Refreshing an Access token</a>
 *
 * @author Sergio del Amo
 * @author Graeme Rocher
 * @since 1.0
 */
@Requires(property = OauthControllerConfigurationProperties.PREFIX + ".enabled", notEquals = StringUtils.FALSE)
@Requires(classes = Controller.class)
@Controller("${" + OauthControllerConfigurationProperties.PREFIX + ".path:/oauth/access_token}")
@Secured(SecurityRule.IS_ANONYMOUS)
public class OauthController {
    private static final Logger LOG = LoggerFactory.getLogger(OauthController.class);

    private final OauthControllerConfiguration oauthControllerConfiguration;
    private final Map<String, ReactiveGrantTypeHandler> handlers;

    public OauthController(Map<String, ReactiveGrantTypeHandler> handlers,
                           OauthControllerConfiguration oauthControllerConfiguration) {
        this.handlers = handlers;
        this.oauthControllerConfiguration = oauthControllerConfiguration;

    }
    /**
     * @param refreshTokenPersistence The persistence mechanism for the refresh token
     * @param refreshTokenValidator The refresh token validator
     * @param oauthControllerConfiguration The controller configuration
     * @param loginHandler The login handler
     * @param refreshTokenCookieConfiguration Refresh Tooken Cookie Configuration
     * @deprecated
     */
    @Deprecated
    public OauthController(@Nullable RefreshTokenPersistence refreshTokenPersistence,
                           @Nullable RefreshTokenValidator refreshTokenValidator,
                           OauthControllerConfiguration oauthControllerConfiguration,
                           @Nullable LoginHandler<HttpRequest<?>, MutableHttpResponse<?>> loginHandler,
                           @Nullable RefreshTokenCookieConfiguration refreshTokenCookieConfiguration) {
        this(
            Map.of(GRANT_TYPE_REFRESH_TOKEN, new RefreshTokenGrantTypeHandler(refreshTokenPersistence, refreshTokenValidator, refreshTokenCookieConfiguration, loginHandler)),
            oauthControllerConfiguration
            );
    }

    /**
     * @param refreshTokenPersistence The persistence mechanism for the refresh token
     * @param refreshTokenValidator The refresh token validator
     * @param oauthControllerConfiguration The controller configuration
     * @param loginHandler The login handler
     * @deprecated Use {@link #OauthController(RefreshTokenPersistence, RefreshTokenValidator, OauthControllerConfiguration, LoginHandler, RefreshTokenCookieConfiguration)} instead.
     */
    @Deprecated(forRemoval = true, since = "4.13.1")
    public OauthController(RefreshTokenPersistence refreshTokenPersistence,
                           RefreshTokenValidator refreshTokenValidator,
                           OauthControllerConfiguration oauthControllerConfiguration,
                           LoginHandler<HttpRequest<?>, MutableHttpResponse<?>> loginHandler) {
        this(refreshTokenPersistence, refreshTokenValidator, oauthControllerConfiguration, loginHandler, null);
    }

    /**
     * @param refreshTokenPersistence The persistence mechanism for the refresh token
     * @param refreshTokenValidator The refresh token validator
     * @param oauthControllerConfigurationProperties The controller configuration
     * @param loginHandler The login handler
     * @deprecated Use {@link #OauthController(RefreshTokenPersistence, RefreshTokenValidator, OauthControllerConfiguration, LoginHandler, RefreshTokenCookieConfiguration)} instead.
     */
    @Deprecated(forRemoval = true, since = "4.11.0")
    public OauthController(RefreshTokenPersistence refreshTokenPersistence,
                           RefreshTokenValidator refreshTokenValidator,
                           OauthControllerConfigurationProperties oauthControllerConfigurationProperties,
                           LoginHandler<HttpRequest<?>, MutableHttpResponse<?>> loginHandler) {
        this(refreshTokenPersistence, refreshTokenValidator, oauthControllerConfigurationProperties, loginHandler, null);
    }

    /**
     * @param request The current request
     * @param body HTTP Request body which will be mapped to a {@link TokenRefreshRequest}.
     * @param cookieRefreshToken The refresh token stored in a cookie
     * @return A response or a failure indicated by the HTTP status
     */
    @Consumes({MediaType.APPLICATION_FORM_URLENCODED, MediaType.APPLICATION_JSON})
    @Post
    @SingleResult
    public Publisher<HttpResponse<?>> index(HttpRequest<?> request,
                                                   @Nullable @Body Map<String, Object> body,
                                                   @Deprecated(forRemoval = true, since = "4.13.1") @Nullable @CookieValue("JWT_REFRESH_TOKEN") String cookieRefreshToken) {
        Optional<MediaType> contentTypeOptional = request.getContentType();
        if (!(contentTypeOptional.isPresent() && oauthControllerConfiguration.getPostContentTypes().contains(contentTypeOptional.get().getName()))) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Unsupported content type {}. OAuth Controller supports: {}",
                    contentTypeOptional.map(MediaType::getName).orElse(""),
                    String.join(",", oauthControllerConfiguration.getPostContentTypes()));
            }
            return Publishers.just(HttpResponse.status(HttpStatus.valueOf(oauthControllerConfiguration.getUnsupportedPostContentTypeStatus())));
        }
        if (body == null) {
            // TODO error
        }
        Object grantType = body.get(GrantTypeHandler.GRANT_TYPE);
        if (grantType == null) {
            //TODO answer error
        }
        ReactiveGrantTypeHandler handler = handlers.get(grantType);
        return handler.handle(request, body);
    }

    /**
     * @param request The current request
     * @param cookieRefreshToken The refresh token stored in a cookie
     * @return A response or a failure indicated by the HTTP status
     */
    @Get
    @SingleResult
    public Publisher<HttpResponse<?>> index(HttpRequest<?> request,
                                                   @Deprecated(forRemoval = true, since = "4.13.1") @Nullable @CookieValue("JWT_REFRESH_TOKEN") String cookieRefreshToken) {
        if (!oauthControllerConfiguration.isGetAllowed()) {
            return Mono.just(HttpResponse.status(HttpStatus.METHOD_NOT_ALLOWED));
        }
        if (handlers.get(RefreshTokenGrantTypeHandler.GRANT_TYPE_REFRESH_TOKEN_TYPE) instanceof RefreshTokenGrantTypeHandler refreshTokenGrantTypeHandler) {
            return refreshTokenGrantTypeHandler.handle(request);
        }
        return Mono.just(HttpResponse.status(HttpStatus.METHOD_NOT_ALLOWED));
    }

}
