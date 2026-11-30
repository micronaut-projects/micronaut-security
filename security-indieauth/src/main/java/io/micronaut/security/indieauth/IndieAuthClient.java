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
package io.micronaut.security.indieauth;

import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.annotation.Experimental;
import io.micronaut.core.convert.value.ConvertibleMultiValues;
import io.micronaut.core.convert.value.MutableConvertibleMultiValuesMap;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.uri.UriBuilder;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.config.SecurityConfigurationProperties;
import io.micronaut.security.handlers.RedirectingLoginHandler;
import io.micronaut.security.oauth2.client.OauthClient;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.PkceChallenge;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.PkceConfigurationProperties;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.PkceFactory;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.persistence.PkcePersistence;
import io.micronaut.security.oauth2.endpoint.authorization.response.AuthorizationErrorResponseException;
import io.micronaut.security.oauth2.endpoint.authorization.response.AuthorizationResponse;
import io.micronaut.security.oauth2.endpoint.authorization.response.DefaultAuthorizationErrorResponse;
import io.micronaut.security.oauth2.endpoint.authorization.state.DefaultStateConfiguration;
import io.micronaut.security.oauth2.endpoint.authorization.state.InvalidStateException;
import io.micronaut.security.oauth2.endpoint.authorization.state.State;
import io.micronaut.security.oauth2.endpoint.authorization.state.StateFactory;
import io.micronaut.security.oauth2.endpoint.authorization.state.StateSerDes;
import io.micronaut.security.oauth2.endpoint.authorization.state.validation.StateValidator;
import io.micronaut.security.oauth2.url.OauthRouteUrlBuilder;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeoutException;

/**
 * An {@link OauthClient} that signs users in with <a href="https://indieauth.spec.indieweb.org">IndieAuth</a>. Its
 * name, {@code indieauth}, gives the routes {@code GET /oauth/login/indieauth?me=<profile URL>} and
 * {@code /oauth/callback/indieauth}.
 *
 * <p>The login discovers the authorization server of the profile URL and redirects to it with PKCE ({@code S256}),
 * {@code state} and {@code me}. A login started from another site (a {@code Sec-Fetch-Site: cross-site} request) is
 * refused, so that a page cannot sign its visitors in with a profile URL of its choice. The callback checks {@code state} and {@code iss}, redeems the code at the
 * authorization endpoint, and confirms that the authorization endpoint of the returned profile URL is the one that
 * issued the code before it calls the {@link IndieAuthAuthenticationMapper}.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Experimental
@Singleton
@Named(IndieAuthConfiguration.CLIENT_NAME)
@Requires(property = IndieAuthConfiguration.PREFIX + ".client-id")
@Requires(beans = RedirectingLoginHandler.class)
// the ID token login handler needs an OpenID Connect ID token, which IndieAuth never has
@Requires(property = SecurityConfigurationProperties.PREFIX + ".authentication", notEquals = IndieAuthClient.AUTHENTICATION_IDTOKEN)
public class IndieAuthClient implements OauthClient {

    static final String AUTHENTICATION_IDTOKEN = "idtoken";

    private static final Logger LOG = LoggerFactory.getLogger(IndieAuthClient.class);
    private static final int DEADLINE_FACTOR = 2;

    private static final String PARAMETER_ME = "me";
    private static final String PARAMETER_ISS = "iss";
    private static final String PARAMETER_ERROR = "error";
    private static final String SCOPE_PROFILE = "profile";
    private static final String SCOPE_EMAIL = "email";
    private static final Set<String> SUPPORTED_SCOPES = Set.of(SCOPE_PROFILE, SCOPE_EMAIL);
    private static final String LOGIN_FAILED = "IndieAuth sign-in failed";
    private static final String NO_STORE = "no-store";
    private static final String SCHEME_SEPARATOR = "://";
    private static final String SEC_FETCH_SITE = "Sec-Fetch-Site";
    private static final String CROSS_SITE = "cross-site";

    private final IndieAuthConfiguration configuration;
    private final String clientId;
    private final Duration deadline;
    private final IndieAuthDiscovery discovery;
    private final IndieAuthCodeRedeemer codeRedeemer;
    private final IndieAuthAuthenticationMapper authenticationMapper;
    private final OauthRouteUrlBuilder<HttpRequest<?>> oauthRouteUrlBuilder;
    private final RedirectingLoginHandler<HttpRequest<?>, MutableHttpResponse<?>> loginHandler;
    private final @Nullable StateFactory stateFactory;
    private final @Nullable StateSerDes stateSerDes;
    private final @Nullable StateValidator stateValidator;
    private final @Nullable PkceFactory pkceFactory;
    private final @Nullable PkcePersistence pkcePersistence;
    private final @Nullable IndieAuthRequestPersistence requestPersistence;

    /**
     * @param configuration The IndieAuth configuration
     * @param discovery The discovery of authorization servers
     * @param codeRedeemer Redeems authorization codes
     * @param authenticationMapper Creates the authentication
     * @param oauthRouteUrlBuilder Builds the callback URL
     * @param loginHandler Responds to a login failure before the redirect
     * @param stateFactory Creates the state, {@code null} if state is disabled
     * @param stateSerDes Reads the state, {@code null} if state is disabled
     * @param stateValidator Validates the state, {@code null} if state is disabled
     * @param pkceFactory Creates the PKCE challenge, {@code null} if PKCE is disabled
     * @param pkcePersistence Reads the PKCE code verifier, {@code null} if PKCE is disabled
     * @param requestPersistence Keeps the request between the login and the callback
     */
    IndieAuthClient(IndieAuthConfiguration configuration,
                    IndieAuthDiscovery discovery,
                    IndieAuthCodeRedeemer codeRedeemer,
                    IndieAuthAuthenticationMapper authenticationMapper,
                    OauthRouteUrlBuilder<HttpRequest<?>> oauthRouteUrlBuilder,
                    RedirectingLoginHandler<HttpRequest<?>, MutableHttpResponse<?>> loginHandler,
                    @Nullable StateFactory stateFactory,
                    @Nullable StateSerDes stateSerDes,
                    @Nullable StateValidator stateValidator,
                    @Nullable PkceFactory pkceFactory,
                    @Nullable PkcePersistence pkcePersistence,
                    @Nullable IndieAuthRequestPersistence requestPersistence) {
        String configuredClientId = IndieAuthUrls.canonicalClientId(configuration.getClientId());
        if (configuredClientId == null) {
            throw new ConfigurationException(IndieAuthConfiguration.PREFIX + ".client-id must be an http or https URL "
                + "(for example https://app.example/indieauth/client) whose host is a domain name, 127.0.0.1 or [::1], "
                + "without fragment, user information or dot segments");
        }
        List<String> scopes = configuration.getScopes();
        if (!SUPPORTED_SCOPES.containsAll(scopes) || scopes.contains(SCOPE_EMAIL) && !scopes.contains(SCOPE_PROFILE)) {
            throw new ConfigurationException(IndieAuthConfiguration.PREFIX + ".scopes accepts profile, or profile and email");
        }
        requirePositive(configuration.getConnectTimeout(), "connect-timeout");
        requirePositive(configuration.getReadTimeout(), "read-timeout");
        if (configuration.getMaxResponseSize() <= 0) {
            throw new ConfigurationException(IndieAuthConfiguration.PREFIX + ".max-response-size must be positive");
        }
        if (configuration.getMaxRedirects() < 0) {
            throw new ConfigurationException(IndieAuthConfiguration.PREFIX + ".max-redirects must not be negative");
        }
        this.configuration = configuration;
        this.clientId = configuredClientId;
        // bounds a whole login or callback, which may chain several requests and redirects
        this.deadline = configuration.getConnectTimeout().plus(configuration.getReadTimeout()).multipliedBy(DEADLINE_FACTOR);
        this.discovery = discovery;
        this.codeRedeemer = codeRedeemer;
        this.authenticationMapper = authenticationMapper;
        this.oauthRouteUrlBuilder = oauthRouteUrlBuilder;
        this.loginHandler = loginHandler;
        this.stateFactory = stateFactory;
        this.stateSerDes = stateSerDes;
        this.stateValidator = stateValidator;
        this.pkceFactory = pkceFactory;
        this.pkcePersistence = pkcePersistence;
        this.requestPersistence = requestPersistence;
    }

    private static void requirePositive(Duration duration, String property) {
        if (duration.isNegative() || duration.isZero()) {
            throw new ConfigurationException(IndieAuthConfiguration.PREFIX + "." + property + " must be positive");
        }
    }

    @Override
    public String getName() {
        return IndieAuthConfiguration.CLIENT_NAME;
    }

    @Override
    public Publisher<MutableHttpResponse<?>> authorizationRedirect(HttpRequest<?> originating) {
        if (!isFlowAvailable()) {
            return Mono.just(loginFailed(originating));
        }
        if (CROSS_SITE.equalsIgnoreCase(originating.getHeaders().get(SEC_FETCH_SITE))) {
            // another site cannot start a sign-in with a profile URL of its choice (login CSRF)
            LOG.debug("IndieAuth login refused: the request comes from another site");
            return Mono.just(loginFailed(originating));
        }
        URI me = IndieAuthUrls.canonicalProfileUrl(originating.getParameters().get(PARAMETER_ME),
            configuration.isAllowHttp(), configuration.isAllowPort());
        if (me == null) {
            LOG.debug("IndieAuth login refused: the me parameter is missing or is not a valid profile URL");
            return Mono.just(loginFailed(originating));
        }
        return discovery.discover(me)
            .timeout(deadline)
            .<MutableHttpResponse<?>>map(server -> redirect(originating, me, server))
            .onErrorResume(e -> {
                debug("IndieAuth login refused: {}", e);
                return Mono.just(loginFailed(originating));
            });
    }

    private MutableHttpResponse<?> redirect(HttpRequest<?> request, URI me, IndieAuthServer server) {
        MutableHttpResponse<?> response = HttpResponse.status(HttpStatus.FOUND);
        String state = stateFactory.buildState(request, response, null);
        PkceChallenge challenge = pkceFactory.buildChallenge(request, response, List.of(IndieAuthDiscovery.S256)).orElse(null);
        if (state == null || challenge == null) {
            LOG.error("IndieAuth login refused: the state or the S256 PKCE challenge could not be created");
            return loginFailed(request);
        }
        requestPersistence.persist(request, response, new IndieAuthRequest(me, server.authorizationEndpoint(), server.issuer()));
        UriBuilder location = UriBuilder.of(server.authorizationEndpoint())
            .queryParam("response_type", AuthorizationResponse.KEY_CODE)
            .queryParam("client_id", clientId)
            .queryParam("redirect_uri", redirectUri(request))
            .queryParam(AuthorizationResponse.KEY_STATE, state)
            .queryParam("code_challenge", challenge.getCodeChallenge())
            .queryParam("code_challenge_method", challenge.getCodeChallengeMethod())
            .queryParam(PARAMETER_ME, me.toString());
        if (!configuration.getScopes().isEmpty()) {
            location.queryParam("scope", String.join(" ", configuration.getScopes()));
        }
        return response
            .header(HttpHeaders.LOCATION, location.build().toString())
            .header(HttpHeaders.CACHE_CONTROL, NO_STORE);
    }

    @Override
    public Publisher<AuthenticationResponse> onCallback(HttpRequest<Map<String, Object>> request) {
        if (!isFlowAvailable()) {
            return Mono.just(AuthenticationResponse.failure(LOGIN_FAILED));
        }
        ConvertibleMultiValues<String> data = responseData(request);
        if (data.contains(PARAMETER_ERROR)) {
            return Mono.error(new AuthorizationErrorResponseException(new DefaultAuthorizationErrorResponse(request, stateSerDes)));
        }
        State state = state(data.get(AuthorizationResponse.KEY_STATE));
        try {
            stateValidator.validate(request, state);
        } catch (InvalidStateException e) {
            return failure("State validation failed");
        }
        String code = data.get(AuthorizationResponse.KEY_CODE);
        if (StringUtils.isEmpty(code)) {
            return failure("The callback has no code");
        }
        IndieAuthRequest indieAuthRequest = requestPersistence.retrieve(request);
        if (indieAuthRequest == null) {
            return failure("No IndieAuth request was found");
        }
        String issuer = indieAuthRequest.issuer();
        if (issuer != null && !issuer.equals(data.get(PARAMETER_ISS))) {
            return failure("The iss parameter does not match the issuer of the authorization server");
        }
        String codeVerifier = pkcePersistence.retrieveCodeVerifier(request).orElse(null);
        if (codeVerifier == null) {
            return failure("No PKCE code verifier was found");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put(AuthorizationResponse.KEY_CODE, code);
        form.put("client_id", clientId);
        form.put("redirect_uri", redirectUri(request));
        form.put("code_verifier", codeVerifier);
        return codeRedeemer.redeem(indieAuthRequest.authorizationEndpoint(), form)
            .flatMap(redemption -> confirm(indieAuthRequest, redemption, data.get(PARAMETER_ISS)))
            // the deadline bounds the requests to other servers, not the application's mapper
            .timeout(deadline)
            .flatMap(profile -> Mono.from(authenticationMapper.createAuthenticationResponse(profile, state)))
            .onErrorResume(e -> {
                debug("IndieAuth callback refused: {}", e);
                return Mono.just(AuthenticationResponse.failure(e instanceof IndieAuthException ? e.getMessage() : LOGIN_FAILED));
            });
    }

    /**
     * Section 5.4: the authorization endpoint of the returned profile URL must be the one that issued the code. The
     * check runs even when the returned profile URL is the one the user entered, because the request was kept in a
     * place the browser controls.
     */
    private Mono<IndieAuthProfile> confirm(IndieAuthRequest indieAuthRequest,
                                           IndieAuthCodeRedeemer.Redemption redemption,
                                           @Nullable String iss) {
        URI me = redemption.me().contains(SCHEME_SEPARATOR)
            ? IndieAuthUrls.canonicalProfileUrl(redemption.me(), configuration.isAllowHttp(), configuration.isAllowPort())
            : null;
        if (me == null) {
            return Mono.error(new IndieAuthException("The authorization endpoint returned an invalid profile URL"));
        }
        return discovery.discover(me)
            .flatMap(server -> {
                String issuer = indieAuthRequest.issuer();
                if (!server.authorizationEndpoint().equals(indieAuthRequest.authorizationEndpoint())
                    || issuer != null && !issuer.equals(server.issuer())) {
                    return Mono.error(new IndieAuthException("The profile URL declares another authorization server"));
                }
                // checked against the server just discovered too, so that a request without issuer skips nothing
                if (server.issuer() != null && !server.issuer().equals(iss)) {
                    return Mono.error(new IndieAuthException("The iss parameter does not match the issuer of the authorization server"));
                }
                // the issuer of the server just discovered, not the one of the request kept by the browser
                return Mono.just(new IndieAuthProfile(me.toString(), server.issuer(), redemption.profile()));
            });
    }

    /**
     * @return Why IndieAuth sign-in cannot work, naming the property to change, or {@code null} if state, PKCE and the
     * request persistence are available
     */
    @Nullable String missingPrerequisite() {
        if (stateFactory == null || stateSerDes == null || stateValidator == null) {
            return "IndieAuth requires the state parameter. Do not set " + DefaultStateConfiguration.PREFIX + ".enabled to false";
        }
        if (pkceFactory == null || pkcePersistence == null) {
            return "IndieAuth requires PKCE. Do not set " + PkceConfigurationProperties.PREFIX + ".enabled to false";
        }
        if (requestPersistence == null) {
            return "IndieAuth has no request persistence. " + IndieAuthConfiguration.PREFIX + ".persistence must be cookie, or session with Micronaut Session";
        }
        return null;
    }

    /**
     * The startup check logs the missing prerequisite as an error once; each request logs it at debug level only.
     */
    private boolean isFlowAvailable() {
        String missing = missingPrerequisite();
        if (missing != null) {
            LOG.debug("IndieAuth sign-in refused: {}", missing);
            return false;
        }
        return true;
    }

    private @Nullable State state(@Nullable String value) {
        if (value == null) {
            return null;
        }
        try {
            return stateSerDes.deserialize(value);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private String redirectUri(HttpRequest<?> request) {
        return oauthRouteUrlBuilder.buildCallbackUrl(request, IndieAuthConfiguration.CLIENT_NAME).toString();
    }

    private MutableHttpResponse<?> loginFailed(HttpRequest<?> request) {
        return loginHandler.loginFailed(AuthenticationResponse.failure(LOGIN_FAILED), request);
    }

    private static Mono<AuthenticationResponse> failure(String reason) {
        LOG.debug("IndieAuth callback refused: {}", reason);
        return Mono.just(AuthenticationResponse.failure(reason));
    }

    private static void debug(String message, Throwable e) {
        if (LOG.isDebugEnabled()) {
            LOG.debug(message, reason(e));
        }
    }

    /**
     * @param e A failure
     * @return A reason that contains no URL or other value sent by the user or a server
     */
    static String reason(Throwable e) {
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
            if (cause instanceof IndieAuthException) {
                return cause.getMessage();
            }
            if (cause instanceof IndieAuthAddressResolverGroup.BlockedAddressException) {
                return "A host resolves to a blocked address";
            }
            if (cause instanceof HttpClientResponseException responseException) {
                return "Unexpected HTTP status " + responseException.code();
            }
            if (cause instanceof TimeoutException) {
                return "The sign-in did not complete in time";
            }
        }
        return e.getClass().getSimpleName();
    }

    private static ConvertibleMultiValues<String> responseData(HttpRequest<Map<String, Object>> request) {
        return request.getBody()
            .map(body -> {
                MutableConvertibleMultiValuesMap<String> map = new MutableConvertibleMultiValuesMap<>();
                body.forEach((key, value) -> map.add(key, value.toString()));
                return (ConvertibleMultiValues<String>) map;
            })
            .orElseGet(request::getParameters);
    }
}
