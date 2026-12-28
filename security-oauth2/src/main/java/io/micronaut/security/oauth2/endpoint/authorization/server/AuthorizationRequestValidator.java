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
package io.micronaut.security.oauth2.endpoint.authorization.server;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpParameters;
import io.micronaut.security.oauth2.client.OauthApplication;
import io.micronaut.security.oauth2.client.OauthApplicationProvider;
import io.micronaut.security.oauth2.endpoint.authorization.AuthorizationControllerConfiguration;
import io.micronaut.security.oauth2.endpoint.authorization.AuthorizationControllerConfigurationProperties;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.CodeChallengeVerifier;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.PlainPkceGenerator;
import io.micronaut.security.oauth2.endpoint.authorization.request.ResponseType;
import io.micronaut.security.oauth2.endpoint.authorization.response.AuthorizationErrorCode;
import io.micronaut.security.oauth2.metadata.OauthAuthorizationServerControllerConfiguration;
import io.micronaut.security.oauth2.metadata.OauthAuthorizationServerControllerConfigurationProperties;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Arrays;
import java.util.List;

/**
 * Validates the parameters of a request to the authorization endpoint.
 *
 * <p>Until the client and its redirect URI are verified an invalid request is answered directly
 * ({@link Result.Invalid}). After that, errors are reported to the client through its redirect URI
 * ({@link Result.InvalidRedirect}).</p>
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1">RFC 6749 Section 4.1.2.1: Error Response</a>
 * @since 5.6.0
 */
@Internal
@Requires(beans = OauthApplicationProvider.class)
@Singleton
public final class AuthorizationRequestValidator {

    static final String PARAM_RESPONSE_TYPE = "response_type";
    static final String PARAM_CLIENT_ID = "client_id";
    static final String PARAM_REDIRECT_URI = "redirect_uri";
    static final String PARAM_SCOPE = "scope";
    static final String PARAM_STATE = "state";
    static final String PARAM_CODE_CHALLENGE = "code_challenge";
    static final String PARAM_CODE_CHALLENGE_METHOD = "code_challenge_method";
    static final String PARAM_RESOURCE = "resource";

    private static final List<String> SINGLE_VALUE_PARAMS = List.of(PARAM_RESPONSE_TYPE, PARAM_SCOPE, PARAM_STATE, PARAM_CODE_CHALLENGE, PARAM_CODE_CHALLENGE_METHOD);
    private static final String SPACE = " ";

    private final OauthApplicationProvider applicationProvider;
    private final RedirectUriValidator redirectUriValidator;
    private final CodeChallengeVerifier codeChallengeVerifier;
    private final AuthorizationControllerConfiguration authorizationControllerConfiguration;
    private final OauthAuthorizationServerControllerConfiguration authorizationServerConfiguration;

    AuthorizationRequestValidator(OauthApplicationProvider applicationProvider,
                                  RedirectUriValidator redirectUriValidator,
                                  CodeChallengeVerifier codeChallengeVerifier,
                                  AuthorizationControllerConfiguration authorizationControllerConfiguration,
                                  OauthAuthorizationServerControllerConfiguration authorizationServerConfiguration) {
        this.applicationProvider = applicationProvider;
        this.redirectUriValidator = redirectUriValidator;
        this.codeChallengeVerifier = codeChallengeVerifier;
        this.authorizationControllerConfiguration = authorizationControllerConfiguration;
        this.authorizationServerConfiguration = authorizationServerConfiguration;
        if (authorizationControllerConfiguration.isPkceRequired() && codeChallengeVerifier.getCodeChallengeMethodsSupported().isEmpty()) {
            throw new ConfigurationException("PKCE is required but the authorization server supports no code challenge method. Set "
                + OauthAuthorizationServerControllerConfigurationProperties.PREFIX + ".code-challenge-methods-supported or set "
                + AuthorizationControllerConfigurationProperties.PREFIX + ".pkce-required to false");
        }
    }

    /**
     * @param parameters The query parameters of the request to the authorization endpoint
     * @return The validated authorization request, or why the request is rejected.
     */
    @NonNull
    public Result validate(@NonNull HttpParameters parameters) {
        if (isRepeated(parameters, PARAM_CLIENT_ID) || isRepeated(parameters, PARAM_REDIRECT_URI)) {
            return new Result.Invalid(AuthorizationErrorCode.INVALID_REQUEST, "client_id and redirect_uri must not be sent more than once");
        }
        String clientId = parameters.get(PARAM_CLIENT_ID);
        if (!StringUtils.hasText(clientId)) {
            return new Result.Invalid(AuthorizationErrorCode.INVALID_REQUEST, "client_id is required");
        }
        OauthApplication application = applicationProvider.findByClientId(clientId);
        if (application == null) {
            return new Result.Invalid(AuthorizationErrorCode.INVALID_REQUEST, "client_id is not registered");
        }
        String redirectUri = parameters.get(PARAM_REDIRECT_URI);
        String resolvedRedirectUri = redirectUriValidator.resolve(application, redirectUri);
        if (resolvedRedirectUri == null || !isAbsoluteUri(resolvedRedirectUri)) {
            return new Result.Invalid(AuthorizationErrorCode.INVALID_REQUEST, "redirect_uri is missing or it is not registered for the client");
        }

        // The client and its redirect URI are verified: from here errors are sent to the client
        String state = isRepeated(parameters, PARAM_STATE) ? null : parameters.get(PARAM_STATE);
        for (String name : SINGLE_VALUE_PARAMS) {
            if (isRepeated(parameters, name)) {
                return new Result.InvalidRedirect(resolvedRedirectUri, state, AuthorizationErrorCode.INVALID_REQUEST, name + " must not be sent more than once");
            }
        }
        String responseType = parameters.get(PARAM_RESPONSE_TYPE);
        if (!StringUtils.hasText(responseType)) {
            return new Result.InvalidRedirect(resolvedRedirectUri, state, AuthorizationErrorCode.INVALID_REQUEST, "response_type is required");
        }
        if (!ResponseType.CODE.toString().equals(responseType)) {
            return new Result.InvalidRedirect(resolvedRedirectUri, state, AuthorizationErrorCode.UNSUPPORTED_RESPONSE_TYPE, "response_type must be code");
        }
        List<String> scopes = scopes(parameters.get(PARAM_SCOPE));
        List<String> scopesSupported = authorizationServerConfiguration.getScopesSupported();
        if (CollectionUtils.isNotEmpty(scopesSupported) && !scopesSupported.containsAll(scopes)) {
            return new Result.InvalidRedirect(resolvedRedirectUri, state, AuthorizationErrorCode.INVALID_SCOPE, "scope includes a scope the authorization server does not support");
        }
        String codeChallenge = parameters.get(PARAM_CODE_CHALLENGE);
        String codeChallengeMethod = null;
        if (codeChallenge == null) {
            if (authorizationControllerConfiguration.isPkceRequired()) {
                return new Result.InvalidRedirect(resolvedRedirectUri, state, AuthorizationErrorCode.INVALID_REQUEST, "code_challenge is required");
            }
            if (parameters.get(PARAM_CODE_CHALLENGE_METHOD) != null) {
                return new Result.InvalidRedirect(resolvedRedirectUri, state, AuthorizationErrorCode.INVALID_REQUEST, "code_challenge_method requires code_challenge");
            }
        } else {
            String method = parameters.get(PARAM_CODE_CHALLENGE_METHOD);
            codeChallengeMethod = method == null ? PlainPkceGenerator.CODE_CHALLENGE_METHOD_PLAIN : method;
            if (!codeChallengeVerifier.isSupported(codeChallengeMethod)) {
                return new Result.InvalidRedirect(resolvedRedirectUri, state, AuthorizationErrorCode.INVALID_REQUEST, "code_challenge_method is not supported");
            }
            if (!CodeChallengeVerifier.isWellFormedCodeChallenge(codeChallenge, codeChallengeMethod)) {
                return new Result.InvalidRedirect(resolvedRedirectUri, state, AuthorizationErrorCode.INVALID_REQUEST, "code_challenge is malformed");
            }
        }
        List<String> resources = parameters.getAll(PARAM_RESOURCE);
        for (String resource : resources) {
            if (!isResourceIndicator(resource)) {
                return new Result.InvalidRedirect(resolvedRedirectUri, state, AuthorizationErrorCode.INVALID_TARGET, "resource must be an absolute URI without a fragment");
            }
        }
        return new Result.Valid(application, new AuthorizationCodeRequest(clientId,
            redirectUri,
            resolvedRedirectUri,
            scopes,
            state,
            codeChallenge,
            codeChallengeMethod,
            resources));
    }

    private static boolean isRepeated(HttpParameters parameters, String name) {
        return parameters.getAll(name).size() > 1;
    }

    private static List<String> scopes(@Nullable String scope) {
        if (!StringUtils.hasText(scope)) {
            return List.of();
        }
        return Arrays.stream(scope.split(SPACE)).filter(StringUtils::hasText).toList();
    }

    private static boolean isAbsoluteUri(String value) {
        return absoluteUri(value) != null;
    }

    private static boolean isResourceIndicator(String value) {
        URI uri = absoluteUri(value);
        return uri != null && uri.getRawFragment() == null;
    }

    @Nullable
    private static URI absoluteUri(String value) {
        try {
            URI uri = new URI(value);
            return uri.isAbsolute() ? uri : null;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    /**
     * Outcome of the validation.
     */
    public sealed interface Result {

        /**
         * The request is valid.
         *
         * @param application The application that makes the request
         * @param request The validated request
         */
        record Valid(@NonNull OauthApplication application, @NonNull AuthorizationCodeRequest request) implements Result {
        }

        /**
         * The request is invalid and the client or its redirect URI could not be verified. The user-agent must not be
         * redirected.
         *
         * @param error The error code
         * @param description Human-readable text. It never contains request values.
         */
        record Invalid(@NonNull AuthorizationErrorCode error, @NonNull String description) implements Result {
        }

        /**
         * The request is invalid and the error is reported to the client through its verified redirect URI.
         *
         * @param redirectUri The verified redirect URI
         * @param state The opaque state value of the client, or {@code null}
         * @param error The error code
         * @param description Human-readable text. It never contains request values.
         */
        record InvalidRedirect(@NonNull String redirectUri,
                               @Nullable String state,
                               @NonNull AuthorizationErrorCode error,
                               @NonNull String description) implements Result {
        }
    }
}
