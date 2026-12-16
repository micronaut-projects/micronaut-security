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
package io.micronaut.security.oauth2.endpoint.token;

import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.async.publisher.Publishers;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.CookieValue;
import io.micronaut.http.annotation.Post;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.endpoints.TokenRefreshRequest;
import io.micronaut.security.oauth2.grants.ReactiveGrantTypeHandler;
import io.micronaut.security.oauth2.client.ClientPassword;
import io.micronaut.security.oauth2.endpoint.AuthenticationMethods;
import io.micronaut.security.rules.SecurityRule;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.Optional;


/**
 *
 * A controller that handles token refresh.
 * @see <a href="https://tools.ietf.org/html/rfc6749#section-6">Refreshing an Access token</a>
 *
 * @author Sergio del Amo
 * @author Graeme Rocher
 * @since 1.0
 */
@Requires(property = TokenControllerConfigurationProperties.PREFIX + ".enabled", notEquals = StringUtils.FALSE)
@Requires(classes = Controller.class)
@Controller("${" + TokenControllerConfigurationProperties.PREFIX + ".path:/oauth/access_token}")
@Secured(SecurityRule.IS_ANONYMOUS)
public class ReactiveTokenController {
    private static final Logger LOG = LoggerFactory.getLogger(ReactiveTokenController.class);

    private final TokenControllerConfiguration tokenControllerConfiguration;
    private final Map<String, ReactiveGrantTypeHandler> handlers;

    public ReactiveTokenController(Map<String, ReactiveGrantTypeHandler> handlers,
                                   TokenControllerConfiguration tokenControllerConfiguration) {
        this.handlers = handlers;
        this.tokenControllerConfiguration = tokenControllerConfiguration;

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
        if (!(contentTypeOptional.isPresent() && tokenControllerConfiguration.getPostContentTypes().contains(contentTypeOptional.get().getName()))) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Unsupported content type {}. OAuth Controller supports: {}",
                    contentTypeOptional.map(MediaType::getName).orElse(""),
                    String.join(",", tokenControllerConfiguration.getPostContentTypes()));
            }
            return Publishers.just(HttpResponse.status(HttpStatus.valueOf(tokenControllerConfiguration.getUnsupportedPostContentTypeStatus())));
        }
        ClientPassword clientPassword = null;
        if (CollectionUtils.isNotEmpty(tokenControllerConfiguration.getAuthMethodsSupported())) {
            if (tokenControllerConfiguration.getAuthMethodsSupported().contains(AuthenticationMethods.CLIENT_SECRET_BASIC)) {
                clientPassword = ClientPassword.of(request.getHeaders());
            }
            if (clientPassword == null && tokenControllerConfiguration.getAuthMethodsSupported().contains(AuthenticationMethods.CLIENT_SECRET_POST)) {
                clientPassword = ClientPassword.of(body);
            }
        }
        // TODO respond with an invalid_request error if the body is null
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(body);
        String grantType = accessTokenRequest.getGrantType();
        // TODO respond with an invalid_request error if the grant type is null
        ReactiveGrantTypeHandler handler = handlers.get(grantType);
        return handler.handle(request, accessTokenRequest, clientPassword);
    }
}
