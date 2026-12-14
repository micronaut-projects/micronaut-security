package io.micronaut.security.oauth2.endpoint.authorization;

import io.micronaut.context.exceptions.BeanInstantiationException;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationRequestValidator;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.authentication.AuthenticationRequest;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.authentication.provider.HttpRequestAuthenticationProvider;
import io.micronaut.security.oauth2.client.OauthApplication;
import io.micronaut.security.oauth2.client.OauthApplicationProvider;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeDetails;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeRequest;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeStore;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationConsent;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationConsentHandler;
import io.micronaut.security.oauth2.metadata.OauthAuthorizationServerMetadata;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthorizationControllerTest {

    private static final String SPEC_NAME = "AuthorizationControllerTest";
    private static final String ENABLED = "micronaut.security.endpoints.oauth.authorization.enabled";
    private static final String ISSUER = "https://auth.example.com";

    // Non-secret example values of RFC 6749 and of RFC 7636 Appendix B
    private static final String CLIENT_ID = "s6BhdRkqt3";
    private static final String REDIRECT_URI = "https://client.example.com/cb";
    private static final String OTHER_REDIRECT_URI = "https://client.example.com/cb2";
    private static final String SINGLE_REDIRECT_CLIENT_ID = "single-redirect-client";
    private static final String SINGLE_REDIRECT_URI = "https://other.example.com/cb?tenant=a";
    private static final String CODE_CHALLENGE_METHODS_SUPPORTED = "micronaut.security.endpoints.oauth.server.code-challenge-methods-supported";
    private static final String CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String USERNAME = "sherlock";
    private static final String PASSWORD = "test-fixture-not-a-secret";

    private static EmbeddedServer server;
    private static BlockingHttpClient client;
    private static InMemoryAuthorizationCodeStore store;
    private static ConfigurableConsentHandler consentHandler;

    @BeforeAll
    static void setup() {
        server = startServer(Map.of("test.consent", StringUtils.TRUE));
        client = client(server);
        store = server.getApplicationContext().getBean(InMemoryAuthorizationCodeStore.class);
        consentHandler = server.getApplicationContext().getBean(ConfigurableConsentHandler.class);
    }

    @AfterAll
    static void cleanup() {
        server.close();
    }

    @BeforeEach
    void reset() {
        store.codes.clear();
        consentHandler.consent = null;
    }

    @Test
    void validRequestRedirectsToTheClientWithAnAuthorizationCode() {
        Instant before = Instant.now();
        HttpResponse<?> response = authorize(client, validParameters());

        assertEquals(HttpStatus.SEE_OTHER, response.getStatus());
        assertEquals("no-store", response.getHeaders().get(HttpHeaders.CACHE_CONTROL));
        assertEquals("no-referrer", response.getHeaders().get("Referrer-Policy"));
        URI location = location(response);
        assertEquals(REDIRECT_URI, withoutQuery(location));
        Map<String, String> query = query(location);
        assertEquals(List.of("code", "state", "iss"), List.copyOf(query.keySet()));
        assertEquals("xyz", query.get("state"));
        assertEquals(ISSUER, query.get("iss"));
        String code = query.get("code");
        assertTrue(code.matches("[0-9a-f]{64}"));

        assertEquals(1, store.codes.size());
        AuthorizationCodeDetails details = store.consume(code);
        assertNotNull(details);
        assertEquals(CLIENT_ID, details.clientId());
        assertEquals(REDIRECT_URI, details.redirectUri());
        assertEquals(List.of("read"), details.scopes());
        assertEquals(CODE_CHALLENGE, details.codeChallenge());
        assertEquals("S256", details.codeChallengeMethod());
        assertEquals(List.of("https://api.example.com/"), details.resources());
        assertEquals(USERNAME, details.authentication().getName());
        assertTrue(details.expiresAt().isAfter(before));
        assertFalse(details.expiresAt().isAfter(Instant.now().plusSeconds(60)));
        assertFalse(details.isExpired(Instant.now()));
        assertTrue(details.isExpired(details.expiresAt()));
        assertNull(store.consume(code), "an authorization code is single use");
    }

    @Test
    void everyRequestIsIssuedADifferentCode() {
        String first = query(location(authorize(client, validParameters()))).get("code");
        String second = query(location(authorize(client, validParameters()))).get("code");

        assertNotNull(first);
        assertNotNull(second);
        assertFalse(first.equals(second));
    }

    @Test
    void redirectUriMayBeOmittedIfTheClientHasOnlyOneAndItsQueryIsKept() {
        Map<String, String> parameters = validParameters();
        parameters.put("client_id", SINGLE_REDIRECT_CLIENT_ID);
        parameters.remove("redirect_uri");

        URI location = location(authorize(client, parameters));

        assertEquals("https://other.example.com/cb", withoutQuery(location));
        Map<String, String> query = query(location);
        assertEquals("a", query.get("tenant"));
        AuthorizationCodeDetails details = store.consume(query.get("code"));
        assertNotNull(details);
        assertEquals(SINGLE_REDIRECT_CLIENT_ID, details.clientId());
        assertNull(details.redirectUri(), "the redirect_uri parameter was not sent");
    }

    @Test
    void scopeStateAndResourceAreOptional() {
        Map<String, String> parameters = validParameters();
        parameters.remove("scope");
        parameters.remove("state");
        parameters.remove("resource");

        Map<String, String> query = query(location(authorize(client, parameters)));

        assertFalse(query.containsKey("state"));
        AuthorizationCodeDetails details = store.consume(query.get("code"));
        assertNotNull(details);
        assertEquals(List.of(), details.scopes());
        assertEquals(List.of(), details.resources());
    }

    @Test
    void consentHandlerDecidesTheGrantedScopes() {
        Map<String, String> parameters = validParameters();
        parameters.put("scope", "read write");
        consentHandler.consent = AuthorizationConsent.approved(List.of("read"));

        Map<String, String> query = query(location(authorize(client, parameters)));

        assertEquals(List.of("read", "write"), consentHandler.lastRequest.scopes());
        assertEquals(REDIRECT_URI, consentHandler.lastRequest.resolvedRedirectUri());
        assertEquals("Example", consentHandler.lastApplication.name());
        assertEquals(USERNAME, consentHandler.lastAuthentication.getName());
        AuthorizationCodeDetails details = store.consume(query.get("code"));
        assertNotNull(details);
        assertEquals(List.of("read"), details.scopes());
    }

    @ParameterizedTest
    @MethodSource
    void requestIsRejectedWithoutRedirectWhenTheClientOrItsRedirectUriCannotBeVerified(String query) {
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class, () -> authorize(client, query));

        assertEquals(HttpStatus.BAD_REQUEST, e.getStatus());
        assertNull(e.getResponse().getHeaders().get(HttpHeaders.LOCATION));
        assertEquals("no-store", e.getResponse().getHeaders().get(HttpHeaders.CACHE_CONTROL));
        assertEquals(MediaType.APPLICATION_JSON_TYPE, e.getResponse().getContentType().orElseThrow());
        Map<?, ?> body = e.getResponse().getBody(Map.class).orElseThrow();
        assertEquals("invalid_request", body.get("error"));
        assertNotNull(body.get("error_description"));
        assertTrue(store.codes.isEmpty());
    }

    static Stream<String> requestIsRejectedWithoutRedirectWhenTheClientOrItsRedirectUriCannotBeVerified() {
        return Stream.of(
            query(with(validParameters(), "client_id", null)),
            query(with(validParameters(), "client_id", "")),
            query(with(validParameters(), "client_id", "unknown-client")),
            query(with(validParameters(), "redirect_uri", null)), // the client has two redirect URLs
            query(with(validParameters(), "redirect_uri", "")),
            query(with(validParameters(), "redirect_uri", "https://attacker.example.com/cb")),
            query(with(validParameters(), "redirect_uri", "https://client.example.com/c")),
            query(with(validParameters(), "redirect_uri", "https://client.example.com/cb/extra")),
            query(with(validParameters(), "redirect_uri", "https://client.example.com/cb?extra=1")),
            query(with(validParameters(), "redirect_uri", "https://CLIENT.example.com/cb")),
            query(with(validParameters(), "redirect_uri", "http://client.example.com/cb")),
            query(with(validParameters(), "redirect_uri", "https://client.example.com.attacker.example.com/cb")),
            query(with(validParameters(), "redirect_uri", SINGLE_REDIRECT_URI)), // registered for another client
            query(validParameters()) + "&client_id=" + SINGLE_REDIRECT_CLIENT_ID,
            query(validParameters()) + "&redirect_uri=" + encode(OTHER_REDIRECT_URI)
        );
    }

    @ParameterizedTest
    @MethodSource
    void invalidRequestOfAVerifiedClientIsReportedToItsRedirectUri(String query, String expectedError) {
        HttpResponse<?> response = authorize(client, query);

        assertEquals(HttpStatus.SEE_OTHER, response.getStatus());
        URI location = location(response);
        assertEquals(REDIRECT_URI, withoutQuery(location));
        Map<String, String> parameters = query(location);
        assertEquals(expectedError, parameters.get("error"));
        assertNotNull(parameters.get("error_description"));
        assertEquals("xyz", parameters.get("state"));
        assertEquals(ISSUER, parameters.get("iss"));
        assertFalse(parameters.containsKey("code"));
        assertTrue(store.codes.isEmpty());
    }

    static Stream<Arguments> invalidRequestOfAVerifiedClientIsReportedToItsRedirectUri() {
        return Stream.of(
            Arguments.of(query(with(validParameters(), "response_type", null)), "invalid_request"),
            Arguments.of(query(with(validParameters(), "response_type", "token")), "unsupported_response_type"),
            Arguments.of(query(with(validParameters(), "response_type", "code token")), "unsupported_response_type"),
            Arguments.of(query(with(validParameters(), "scope", "admin")), "invalid_scope"),
            Arguments.of(query(with(validParameters(), "scope", "read admin")), "invalid_scope"),
            Arguments.of(query(with(validParameters(), "code_challenge", null)), "invalid_request"),
            Arguments.of(query(with(validParameters(), "code_challenge", "too-short")), "invalid_request"),
            Arguments.of(query(with(validParameters(), "code_challenge", CODE_CHALLENGE.substring(1) + "!")), "invalid_request"),
            Arguments.of(query(with(validParameters(), "code_challenge", CODE_CHALLENGE + "a")), "invalid_request"), // a S256 code challenge has 43 characters
            Arguments.of(query(with(validParameters(), "code_challenge", CODE_CHALLENGE.substring(1) + ".")), "invalid_request"), // '.' is not base64url
            Arguments.of(query(with(validParameters(), "code_challenge_method", null)), "invalid_request"), // defaults to plain, which is not supported
            Arguments.of(query(with(validParameters(), "code_challenge_method", "plain")), "invalid_request"),
            Arguments.of(query(with(validParameters(), "code_challenge_method", "s256")), "invalid_request"),
            Arguments.of(query(with(validParameters(), "code_challenge_method", "S512")), "invalid_request"),
            Arguments.of(query(with(validParameters(), "resource", "not-a-uri")), "invalid_target"),
            Arguments.of(query(with(validParameters(), "resource", "/relative")), "invalid_target"),
            Arguments.of(query(with(validParameters(), "resource", "https://api.example.com/#fragment")), "invalid_target"),
            Arguments.of(query(validParameters()) + "&response_type=code", "invalid_request"),
            Arguments.of(query(validParameters()) + "&scope=write", "invalid_request"),
            Arguments.of(query(validParameters()) + "&code_challenge=" + CODE_CHALLENGE, "invalid_request"),
            Arguments.of(query(validParameters()) + "&code_challenge_method=S256", "invalid_request")
        );
    }

    @Test
    void requestThatDoesNotAcceptHtmlIsHandledToo() {
        HttpResponse<?> response = client.exchange(HttpRequest.GET("/oauth/authorize?" + query(validParameters())).basicAuth(USERNAME, PASSWORD));

        assertEquals(HttpStatus.SEE_OTHER, response.getStatus());
        assertNotNull(query(location(response)).get("code"));
    }

    @Test
    void repeatedStateIsNotEchoed() {
        Map<String, String> parameters = query(location(authorize(client, query(validParameters()) + "&state=other")));

        assertEquals("invalid_request", parameters.get("error"));
        assertFalse(parameters.containsKey("state"));
    }

    @Test
    void deniedConsentIsReportedToTheClient() {
        consentHandler.consent = AuthorizationConsent.denied();

        Map<String, String> parameters = query(location(authorize(client, validParameters())));

        assertEquals("access_denied", parameters.get("error"));
        assertEquals("xyz", parameters.get("state"));
        assertTrue(store.codes.isEmpty());
    }

    @Test
    void consentHandlerMaySendTheResourceOwnerToAConsentPage() {
        consentHandler.consent = AuthorizationConsent.redirect(URI.create("/consent?request=42"));

        HttpResponse<?> response = authorize(client, validParameters());

        assertEquals(HttpStatus.SEE_OTHER, response.getStatus());
        assertEquals("/consent?request=42", response.getHeaders().get(HttpHeaders.LOCATION));
        assertEquals("no-store", response.getHeaders().get(HttpHeaders.CACHE_CONTROL));
        assertTrue(store.codes.isEmpty());
    }

    @Test
    void unauthenticatedUserIsRedirectedToLogin() {
        HttpResponse<?> response = client.exchange(HttpRequest.GET("/oauth/authorize?" + query(validParameters())).accept(MediaType.TEXT_HTML));

        assertEquals(HttpStatus.SEE_OTHER, response.getStatus());
        assertEquals("/login", response.getHeaders().get(HttpHeaders.LOCATION));
        assertTrue(store.codes.isEmpty());
    }

    @Test
    void unauthenticatedApiRequestIsUnauthorized() {
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
            () -> client.exchange(HttpRequest.GET("/oauth/authorize?" + query(validParameters()))));

        assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
        assertTrue(store.codes.isEmpty());
    }

    @Test
    void wrongCredentialsAreUnauthorized() {
        MutableHttpRequest<?> request = HttpRequest.GET("/oauth/authorize?" + query(validParameters())).basicAuth(USERNAME, "wrong");

        HttpClientResponseException e = assertThrows(HttpClientResponseException.class, () -> client.exchange(request));

        assertEquals(HttpStatus.UNAUTHORIZED, e.getStatus());
        assertTrue(store.codes.isEmpty());
    }

    @Test
    void controllerIsRegisteredWhenTheRequiredBeansExist() {
        assertTrue(server.getApplicationContext().containsBean(AuthorizationController.class));
    }

    @Test
    void metadataPublishesTheAuthorizationEndpoint() {
        assertEquals(ISSUER + "/oauth/authorize", server.getApplicationContext().getBean(OauthAuthorizationServerMetadata.class).authorizationEndpoint());
    }

    @Test
    void defaultConsentHandlerDeniesEveryRequest() {
        try (EmbeddedServer embeddedServer = startServer(Map.of())) {
            Map<String, String> parameters = query(location(authorize(client(embeddedServer), validParameters())));

            assertEquals("access_denied", parameters.get("error"));
            assertTrue(embeddedServer.getApplicationContext().getBean(InMemoryAuthorizationCodeStore.class).codes.isEmpty());
        }
    }

    @Test
    void codeChallengeIsOptionalWhenPkceIsNotRequired() {
        try (EmbeddedServer embeddedServer = startServer(Map.of("test.consent", StringUtils.TRUE,
            "micronaut.security.endpoints.oauth.authorization.pkce-required", StringUtils.FALSE,
            "micronaut.security.endpoints.oauth.authorization.code-expiration", "5m",
            "micronaut.security.endpoints.oauth.authorization.path", "/authorize"))) {
            BlockingHttpClient httpClient = client(embeddedServer);
            Map<String, String> parameters = validParameters();
            parameters.remove("code_challenge");
            parameters.remove("code_challenge_method");

            HttpResponse<?> response = httpClient.exchange(HttpRequest.GET("/authorize?" + query(parameters)).basicAuth(USERNAME, PASSWORD));

            AuthorizationCodeDetails details = embeddedServer.getApplicationContext().getBean(InMemoryAuthorizationCodeStore.class)
                .consume(query(location(response)).get("code"));
            assertNotNull(details);
            assertNull(details.codeChallenge());
            assertNull(details.codeChallengeMethod());
            assertTrue(details.expiresAt().isAfter(Instant.now().plusSeconds(240)));

            // a code challenge method without a code challenge is still rejected
            parameters.put("code_challenge_method", "S256");
            assertEquals("invalid_request", query(location(authorize(httpClient, "/authorize", query(parameters)))).get("error"));
            // and a code challenge that is sent is still validated
            parameters.put("code_challenge", "too-short");
            assertEquals("invalid_request", query(location(authorize(httpClient, "/authorize", query(parameters)))).get("error"));
        }
    }

    @Test
    void pkceRequiredWithoutACodeChallengeMethodIsAConfigurationError() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME,
            "test.store", StringUtils.TRUE,
            CODE_CHALLENGE_METHODS_SUPPORTED, List.of()))) {
            BeanInstantiationException e = assertThrows(BeanInstantiationException.class, () -> context.getBean(AuthorizationRequestValidator.class));
            ConfigurationException cause = assertInstanceOf(ConfigurationException.class, e.getCause());
            assertTrue(cause.getMessage().contains("pkce-required"));
            assertTrue(cause.getMessage().contains("code-challenge-methods-supported"));
        }
    }

    @Test
    void codeChallengeIsRejectedWhenNoCodeChallengeMethodIsSupported() {
        try (EmbeddedServer embeddedServer = startServer(Map.of("test.consent", StringUtils.TRUE,
            "micronaut.security.endpoints.oauth.authorization.pkce-required", StringUtils.FALSE,
            CODE_CHALLENGE_METHODS_SUPPORTED, List.of()))) {
            BlockingHttpClient httpClient = client(embeddedServer);

            assertEquals("invalid_request", query(location(authorize(httpClient, validParameters()))).get("error"));

            Map<String, String> parameters = validParameters();
            parameters.remove("code_challenge");
            parameters.remove("code_challenge_method");
            assertNotNull(query(location(authorize(httpClient, parameters))).get("code"));
        }
    }

    @Test
    void controllerIsEnabledByDefaultWhenTheRequiredBeansExist() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME,
            "test.store", StringUtils.TRUE,
            "micronaut.security.endpoints.oauth.server.issuer", ISSUER))) {
            assertTrue(context.getBean(AuthorizationControllerConfiguration.class).isEnabled());
            assertTrue(context.containsBean(AuthorizationController.class));
            assertEquals(ISSUER + "/oauth/authorize", context.getBean(OauthAuthorizationServerMetadata.class).authorizationEndpoint());
        }
    }

    @Test
    void controllerCanBeDisabled() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME,
            "test.store", StringUtils.TRUE,
            ENABLED, StringUtils.FALSE,
            "micronaut.security.endpoints.oauth.server.issuer", ISSUER))) {
            assertFalse(context.getBean(AuthorizationControllerConfiguration.class).isEnabled());
            assertFalse(context.containsBean(AuthorizationController.class));
            assertNull(context.getBean(OauthAuthorizationServerMetadata.class).authorizationEndpoint());
        }
    }

    @Test
    void metadataDoesNotPublishTheAuthorizationEndpointWhenTheControllerIsNotLoaded() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.endpoints.oauth.server.issuer", ISSUER))) {
            assertTrue(context.getBean(AuthorizationControllerConfiguration.class).isEnabled());
            assertFalse(context.containsBean(AuthorizationController.class));
            assertNull(context.getBean(OauthAuthorizationServerMetadata.class).authorizationEndpoint());
        }
    }

    @Test
    void controllerNeedsAnAuthorizationCodeStore() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME))) {
            assertTrue(context.containsBean(OauthApplicationProvider.class));
            assertFalse(context.containsBean(AuthorizationController.class));
        }
    }

    @Test
    void controllerNeedsAnOauthApplicationProvider() {
        try (ApplicationContext context = ApplicationContext.run()) {
            assertFalse(context.containsBean(AuthorizationController.class));
        }
    }

    private static EmbeddedServer startServer(Map<String, Object> extra) {
        Map<String, Object> configuration = new HashMap<>(Map.of(
            "spec.name", SPEC_NAME,
            "test.store", StringUtils.TRUE,
            "micronaut.security.endpoints.oauth.server.issuer", ISSUER,
            "micronaut.security.endpoints.oauth.server.scopes-supported", List.of("read", "write"),
            "micronaut.security.redirect.unauthorized.url", "/login",
            "micronaut.http.client.follow-redirects", false));
        configuration.putAll(extra);
        return ApplicationContext.run(EmbeddedServer.class, configuration);
    }

    private static BlockingHttpClient client(EmbeddedServer embeddedServer) {
        return embeddedServer.getApplicationContext().createBean(HttpClient.class, embeddedServer.getURL()).toBlocking();
    }

    private static HttpResponse<?> authorize(BlockingHttpClient httpClient, Map<String, String> parameters) {
        return authorize(httpClient, query(parameters));
    }

    private static HttpResponse<?> authorize(BlockingHttpClient httpClient, String query) {
        return authorize(httpClient, "/oauth/authorize", query);
    }

    private static HttpResponse<?> authorize(BlockingHttpClient httpClient, String path, String query) {
        return httpClient.exchange(HttpRequest.GET(path + "?" + query).accept(MediaType.TEXT_HTML).basicAuth(USERNAME, PASSWORD), Map.class);
    }

    private static Map<String, String> validParameters() {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("response_type", "code");
        parameters.put("client_id", CLIENT_ID);
        parameters.put("redirect_uri", REDIRECT_URI);
        parameters.put("scope", "read");
        parameters.put("state", "xyz");
        parameters.put("code_challenge", CODE_CHALLENGE);
        parameters.put("code_challenge_method", "S256");
        parameters.put("resource", "https://api.example.com/");
        return parameters;
    }

    private static Map<String, String> with(Map<String, String> parameters, String name, @Nullable String value) {
        if (value == null) {
            parameters.remove(name);
        } else {
            parameters.put(name, value);
        }
        return parameters;
    }

    private static String query(Map<String, String> parameters) {
        List<String> pairs = new ArrayList<>();
        parameters.forEach((name, value) -> pairs.add(name + "=" + encode(value)));
        return String.join("&", pairs);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static URI location(HttpResponse<?> response) {
        String location = response.getHeaders().get(HttpHeaders.LOCATION);
        assertNotNull(location);
        return URI.create(location);
    }

    private static String withoutQuery(URI uri) {
        return uri.getScheme() + "://" + uri.getAuthority() + uri.getPath();
    }

    private static Map<String, String> query(URI uri) {
        Map<String, String> parameters = new LinkedHashMap<>();
        for (String pair : uri.getRawQuery().split("&")) {
            String[] nameAndValue = pair.split("=", 2);
            parameters.put(URLDecoder.decode(nameAndValue[0], StandardCharsets.UTF_8), URLDecoder.decode(nameAndValue[1], StandardCharsets.UTF_8));
        }
        return parameters;
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class InMemoryOauthApplicationProvider implements OauthApplicationProvider {
        private final Map<String, OauthApplication> applications = Map.of(
            CLIENT_ID, new OauthApplication("Example", null, null, null, null, List.of(REDIRECT_URI, OTHER_REDIRECT_URI)),
            SINGLE_REDIRECT_CLIENT_ID, new OauthApplication("Single", null, null, null, null, List.of(SINGLE_REDIRECT_URI)));

        @Override
        @Nullable
        public OauthApplication findByClientId(@NonNull String clientId) {
            return applications.get(clientId);
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Requires(property = "test.store", value = StringUtils.TRUE)
    @Singleton
    static class InMemoryAuthorizationCodeStore implements AuthorizationCodeStore {
        final Map<String, AuthorizationCodeDetails> codes = new ConcurrentHashMap<>();

        @Override
        public void save(@NonNull String code, @NonNull AuthorizationCodeDetails details) {
            codes.put(code, details);
        }

        @Override
        @Nullable
        public AuthorizationCodeDetails consume(@NonNull String code) {
            AuthorizationCodeDetails details = codes.remove(code);
            return details == null || details.isExpired(Instant.now()) ? null : details;
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Requires(property = "test.consent", value = StringUtils.TRUE)
    @Singleton
    static class ConfigurableConsentHandler implements AuthorizationConsentHandler {
        volatile AuthorizationConsent consent;
        volatile Authentication lastAuthentication;
        volatile OauthApplication lastApplication;
        volatile AuthorizationCodeRequest lastRequest;

        @Override
        @NonNull
        public AuthorizationConsent consent(@NonNull HttpRequest<?> request,
                                            @NonNull Authentication authentication,
                                            @NonNull OauthApplication application,
                                            @NonNull AuthorizationCodeRequest authorizationRequest) {
            lastAuthentication = authentication;
            lastApplication = application;
            lastRequest = authorizationRequest;
            return consent != null ? consent : AuthorizationConsent.approved(authorizationRequest.scopes());
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class MockAuthenticationProvider<B> implements HttpRequestAuthenticationProvider<B> {
        @Override
        @NonNull
        public AuthenticationResponse authenticate(@Nullable HttpRequest<B> requestContext,
                                                   @NonNull AuthenticationRequest<String, String> authRequest) {
            return USERNAME.equals(authRequest.getIdentity()) && PASSWORD.equals(authRequest.getSecret())
                ? AuthenticationResponse.success(USERNAME)
                : AuthenticationResponse.failure();
        }
    }
}
