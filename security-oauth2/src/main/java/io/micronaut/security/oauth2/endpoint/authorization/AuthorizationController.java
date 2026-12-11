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
package io.micronaut.security.oauth2.endpoint.authorization;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.uri.UriBuilder;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.oauth2.client.OauthApplication;
import io.micronaut.security.oauth2.client.OauthApplicationProvider;
import io.micronaut.security.oauth2.endpoint.authorization.response.AuthorizationErrorCode;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeDetails;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeGenerator;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeRequest;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeStore;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationConsent;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationConsentHandler;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationRequestValidator;
import io.micronaut.security.oauth2.metadata.OauthAuthorizationServerControllerConfiguration;
import io.micronaut.security.rules.SecurityRule;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The authorization endpoint of an OAuth 2.0 authorization server, for the authorization code grant. It validates the
 * authorization request, asks for the resource owner's consent and sends the user-agent back to the client with an
 * authorization code.
 *
 * <p>The resource owner must be authenticated. A user who is not is handled as for any other secured route, typically
 * with a redirect to the login page of the application.</p>
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-3.1">RFC 6749 Section 3.1: Authorization Endpoint</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-4.1">RFC 6749 Section 4.1: Authorization Code Grant</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7636">RFC 7636: Proof Key for Code Exchange by OAuth Public Clients</a>
 * @since 5.6.0
 */
@Requires(property = AuthorizationControllerConfigurationProperties.PREFIX + ".enabled", notEquals = StringUtils.FALSE, defaultValue = "" + AuthorizationControllerConfigurationProperties.DEFAULT_ENABLED)
@Requires(classes = Controller.class)
@Requires(beans = { OauthApplicationProvider.class, AuthorizationCodeStore.class })
@Controller("${" + AuthorizationControllerConfigurationProperties.PREFIX + ".path:" + AuthorizationControllerConfigurationProperties.DEFAULT_PATH + "}")
@Secured(SecurityRule.IS_AUTHENTICATED)
@ExecuteOn(TaskExecutors.BLOCKING)
public class AuthorizationController {

    private static final String PARAM_CODE = "code";
    private static final String PARAM_STATE = "state";
    private static final String PARAM_ISS = "iss";
    private static final String PARAM_ERROR = "error";
    private static final String PARAM_ERROR_DESCRIPTION = "error_description";
    private static final String NO_STORE = "no-store";
    private static final String REFERRER_POLICY = "Referrer-Policy";
    private static final String NO_REFERRER = "no-referrer";

    private final AuthorizationRequestValidator authorizationRequestValidator;
    private final AuthorizationConsentHandler authorizationConsentHandler;
    private final AuthorizationCodeGenerator authorizationCodeGenerator;
    private final AuthorizationCodeStore authorizationCodeStore;
    private final AuthorizationControllerConfiguration authorizationControllerConfiguration;
    private final OauthAuthorizationServerControllerConfiguration authorizationServerConfiguration;

    /**
     * @param authorizationRequestValidator Validates the authorization request
     * @param authorizationConsentHandler Decides whether the resource owner consents
     * @param authorizationCodeGenerator Generates authorization codes
     * @param authorizationCodeStore Keeps the authorization codes issued
     * @param authorizationControllerConfiguration Authorization endpoint configuration
     * @param authorizationServerConfiguration Authorization server configuration
     */
    public AuthorizationController(AuthorizationRequestValidator authorizationRequestValidator,
                                   AuthorizationConsentHandler authorizationConsentHandler,
                                   AuthorizationCodeGenerator authorizationCodeGenerator,
                                   AuthorizationCodeStore authorizationCodeStore,
                                   AuthorizationControllerConfiguration authorizationControllerConfiguration,
                                   OauthAuthorizationServerControllerConfiguration authorizationServerConfiguration) {
        this.authorizationRequestValidator = authorizationRequestValidator;
        this.authorizationConsentHandler = authorizationConsentHandler;
        this.authorizationCodeGenerator = authorizationCodeGenerator;
        this.authorizationCodeStore = authorizationCodeStore;
        this.authorizationControllerConfiguration = authorizationControllerConfiguration;
        this.authorizationServerConfiguration = authorizationServerConfiguration;
    }

    /**
     * Handles an authorization request.
     *
     * @param request The HTTP request. The parameters of the authorization request are in its query.
     * @param authentication The authenticated resource owner
     * @return A redirect to the client with an authorization code or an error, a redirect to ask for the resource
     * owner's consent, or a 400 response if the client or its redirect URI cannot be verified.
     */
    @Get(produces = { MediaType.TEXT_HTML, MediaType.APPLICATION_JSON })
    public HttpResponse<?> authorize(HttpRequest<?> request, Authentication authentication) {
        return switch (authorizationRequestValidator.validate(request.getParameters())) {
            case AuthorizationRequestValidator.Result.Invalid invalid ->
                secure(HttpResponse.badRequest(errorParameters(invalid.error(), invalid.description())).contentType(MediaType.APPLICATION_JSON_TYPE));
            case AuthorizationRequestValidator.Result.InvalidRedirect invalid ->
                errorRedirect(invalid.redirectUri(), invalid.state(), invalid.error(), invalid.description());
            case AuthorizationRequestValidator.Result.Valid valid ->
                authorize(request, authentication, valid.application(), valid.request());
        };
    }

    private HttpResponse<?> authorize(HttpRequest<?> request,
                                      Authentication authentication,
                                      OauthApplication application,
                                      AuthorizationCodeRequest authorizationRequest) {
        AuthorizationConsent consent = authorizationConsentHandler.consent(request, authentication, application, authorizationRequest);
        return switch (consent) {
            case AuthorizationConsent.Denied denied ->
                errorRedirect(authorizationRequest.resolvedRedirectUri(), authorizationRequest.state(), AuthorizationErrorCode.ACCESS_DENIED, "The resource owner or the authorization server denied the request");
            case AuthorizationConsent.Redirect redirect ->
                secure(HttpResponse.seeOther(redirect.location()));
            case AuthorizationConsent.Approved approved -> {
                String code = authorizationCodeGenerator.generate();
                authorizationCodeStore.save(code, new AuthorizationCodeDetails(authorizationRequest.clientId(),
                    authorizationRequest.redirectUri(),
                    approved.scopes(),
                    authorizationRequest.codeChallenge(),
                    authorizationRequest.codeChallengeMethod(),
                    authorizationRequest.resources(),
                    authentication,
                    Instant.now().plus(authorizationControllerConfiguration.getCodeExpiration())));
                Map<String, String> parameters = new LinkedHashMap<>();
                parameters.put(PARAM_CODE, code);
                yield redirect(authorizationRequest.resolvedRedirectUri(), authorizationRequest.state(), parameters);
            }
        };
    }

    private HttpResponse<?> errorRedirect(String redirectUri, @Nullable String state, AuthorizationErrorCode error, String description) {
        return redirect(redirectUri, state, errorParameters(error, description));
    }

    private HttpResponse<?> redirect(String redirectUri, @Nullable String state, Map<String, String> parameters) {
        UriBuilder builder = UriBuilder.of(URI.create(redirectUri));
        parameters.forEach(builder::queryParam);
        if (state != null) {
            builder.queryParam(PARAM_STATE, state);
        }
        String issuer = authorizationServerConfiguration.getIssuer();
        if (StringUtils.hasText(issuer)) {
            builder.queryParam(PARAM_ISS, issuer);
        }
        return secure(HttpResponse.seeOther(builder.build()));
    }

    private static Map<String, String> errorParameters(AuthorizationErrorCode error, String description) {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put(PARAM_ERROR, error.getErrorCode());
        parameters.put(PARAM_ERROR_DESCRIPTION, description);
        return parameters;
    }

    private static <T> MutableHttpResponse<T> secure(MutableHttpResponse<T> response) {
        return response.header(HttpHeaders.CACHE_CONTROL, NO_STORE)
            .header(REFERRER_POLICY, NO_REFERRER);
    }
}
