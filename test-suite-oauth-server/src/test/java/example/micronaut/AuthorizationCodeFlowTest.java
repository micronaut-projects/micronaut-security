package example.micronaut;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import example.micronaut.OauthServer.TokenResponse;
import example.micronaut.authorization.AuthorizationCodeEntity;
import example.micronaut.authorization.AuthorizationCodeRepository;
import example.micronaut.authorization.ConsentService;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The authorization code grant with PKCE, from the authorization request to the tokens, and the requests the
 * authorization server has to reject.
 */
class AuthorizationCodeFlowTest {

    private static final String ISSUER = "http://localhost:8080";

    private static OauthServer oauthServer;
    private static ConsentService consentService;

    @BeforeAll
    static void setup() {
        oauthServer = new OauthServer();
        consentService = oauthServer.context.getBean(ConsentService.class);
    }

    @AfterAll
    static void cleanup() {
        oauthServer.close();
    }

    @BeforeEach
    void consentGranted() {
        consentService.grant(DemoData.USERNAME, DemoData.CLIENT_ID, List.of("profile"));
    }

    @Test
    void aUserLogsInConsentsAndTheClientGetsTokens() throws Exception {
        Browser browser = oauthServer.browser();
        String authorizeUri = OauthServer.authorizeUri(Map.of("scope", "profile email"));

        // the user is not logged in: the authorization endpoint sends them to the login page
        HttpResponse<String> anonymous = browser.get(authorizeUri);
        assertEquals(HttpStatus.SEE_OTHER, anonymous.getStatus());
        assertEquals("/login", Browser.location(anonymous));

        // after logging in the user returns to the authorization request
        HttpResponse<String> login = browser.login(DemoData.USERNAME, DemoData.PASSWORD);
        assertEquals(HttpStatus.SEE_OTHER, login.getStatus());
        assertTrue(Browser.location(login).contains("/oauth/authorize?"), Browser.location(login));

        // the user did not grant the email scope yet: they are sent to the consent page
        HttpResponse<String> authorize = browser.get(authorizeUri);
        assertEquals(HttpStatus.SEE_OTHER, authorize.getStatus());
        String consentUri = Browser.location(authorize);
        assertTrue(consentUri.startsWith("/consent?"), consentUri);

        HttpResponse<String> consentPage = browser.get(consentUri);
        assertEquals(HttpStatus.OK, consentPage.getStatus());
        assertTrue(consentPage.body().contains("Demo application"));
        assertTrue(consentPage.body().contains("<code>email</code>"));

        HttpResponse<String> allowed = browser.post(consentUri, Map.of("decision", "allow", "csrfToken", Browser.csrfTokenOf(consentPage.body())));
        assertEquals(HttpStatus.SEE_OTHER, allowed.getStatus());
        assertTrue(Browser.location(allowed).startsWith("/oauth/authorize?"), Browser.location(allowed));

        // the authorization endpoint redirects to the client with the code
        HttpResponse<String> approved = browser.get(Browser.location(allowed));
        assertEquals(HttpStatus.SEE_OTHER, approved.getStatus());
        String callback = Browser.location(approved);
        assertTrue(callback.startsWith(DemoData.REDIRECT_URI + "?"), callback);
        Map<String, String> callbackParameters = Browser.queryParameters(callback);
        assertEquals("af0ifjsldkj", callbackParameters.get("state"));
        assertEquals(ISSUER, callbackParameters.get("iss"));
        String code = callbackParameters.get("code");
        assertNotNull(code);

        // the client redeems the code
        TokenResponse tokens = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, codeRequest(code));
        assertEquals(200, tokens.status(), tokens.body().toString());
        assertEquals("Bearer", tokens.body().get("token_type"));
        assertNotNull(tokens.refreshToken());

        // the access token is a JWT signed with the key the server publishes
        SignedJWT jwt = SignedJWT.parse(tokens.accessToken());
        RSAKey key = JWKSet.parse(oauthServer.get("/keys", String.class)).getKeys().getFirst().toRSAKey();
        assertTrue(jwt.verify(new RSASSAVerifier(key)));
        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        assertEquals(DemoData.USERNAME, claims.getSubject());
        assertEquals(DemoData.CLIENT_ID, claims.getStringClaim("client_id"));
        assertEquals("profile email", claims.getStringClaim("scope"));
        assertTrue(claims.getExpirationTime().toInstant().isAfter(Instant.now()));

        // the consent is remembered: the next request is approved without asking
        HttpResponse<String> again = browser.get(authorizeUri);
        assertTrue(Browser.location(again).startsWith(DemoData.REDIRECT_URI + "?code="), Browser.location(again));
    }

    @Test
    void theUserCanDenyTheRequest() {
        Browser browser = oauthServer.loggedInBrowser();
        String authorizeUri = OauthServer.authorizeUri(Map.of("scope", "email"));
        String consentUri = Browser.location(browser.get(authorizeUri));

        HttpResponse<String> denied = browser.post(consentUri, Map.of("decision", "deny", "csrfToken", browser.csrfToken(consentUri)));
        String callback = Browser.location(browser.get(Browser.location(denied)));

        assertTrue(callback.startsWith(DemoData.REDIRECT_URI + "?"), callback);
        Map<String, String> parameters = Browser.queryParameters(callback);
        assertEquals("access_denied", parameters.get("error"));
        assertEquals("af0ifjsldkj", parameters.get("state"));
        assertNull(parameters.get("code"));

        // the denial is not remembered: the user is asked again
        assertTrue(Browser.location(browser.get(authorizeUri)).startsWith("/consent?"));
    }

    @Test
    void theConsentFormIsProtectedAgainstCsrf() {
        Browser browser = oauthServer.loggedInBrowser();
        String authorizeUri = OauthServer.authorizeUri(Map.of("scope", "email"));
        String consentUri = Browser.location(browser.get(authorizeUri));

        HttpResponse<String> forged = browser.post(consentUri, Map.of("decision", "allow"));

        assertEquals(HttpStatus.FORBIDDEN, forged.getStatus());
        assertFalse(consentService.isGranted(DemoData.USERNAME, DemoData.CLIENT_ID, List.of("email")));
    }

    @Test
    void aRedirectUriWhichIsNotRegisteredIsRejectedWithoutRedirecting() {
        Browser browser = oauthServer.loggedInBrowser();

        HttpResponse<String> response = browser.get(OauthServer.authorizeUri(Map.of("redirect_uri", "https://attacker.example.com/callback")));

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatus());
        assertNull(response.getHeaders().get("Location"));
    }

    @Test
    void anAuthorizationRequestWithoutCodeChallengeIsRejected() {
        Browser browser = oauthServer.loggedInBrowser();
        Map<String, String> withoutPkce = new LinkedHashMap<>();
        withoutPkce.put("code_challenge", null);
        withoutPkce.put("code_challenge_method", null);

        String callback = Browser.location(browser.get(OauthServer.authorizeUri(withoutPkce)));

        assertEquals("invalid_request", Browser.queryParameters(callback).get("error"));
    }

    @Test
    void aCodeIsRedeemedOnlyOnce() {
        String code = authorizationCode();

        assertEquals(200, oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, codeRequest(code)).status());
        TokenResponse second = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, codeRequest(code));

        assertEquals(400, second.status());
        assertEquals("invalid_grant", second.error());
    }

    @Test
    void aWrongCodeVerifierIsRejectedAndUsesUpTheCode() {
        String code = authorizationCode();
        Map<String, String> wrongVerifier = codeRequest(code);
        wrongVerifier.put("code_verifier", "a".repeat(43));

        TokenResponse rejected = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, wrongVerifier);

        assertEquals(400, rejected.status());
        assertEquals("invalid_grant", rejected.error());
        assertEquals("invalid_grant", oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, codeRequest(code)).error());
    }

    @Test
    void aWrongClientSecretIsRejectedAndDoesNotUseUpTheCode() {
        String code = authorizationCode();

        TokenResponse rejected = oauthServer.token(DemoData.CLIENT_ID, "wrong-secret", codeRequest(code));

        assertEquals("invalid_client", rejected.error());
        assertTrue(rejected.status() == 400 || rejected.status() == 401, "status " + rejected.status());
        assertEquals(200, oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, codeRequest(code)).status());
    }

    @Test
    void aConfidentialClientHasToAuthenticate() {
        Map<String, String> request = codeRequest(authorizationCode());
        request.put("client_id", DemoData.CLIENT_ID);

        assertEquals("invalid_client", oauthServer.token(request).error());
    }

    @Test
    void theRedirectUriOfTheTokenRequestHasToMatch() {
        Map<String, String> request = codeRequest(authorizationCode());
        request.put("redirect_uri", "http://localhost:9090/other");

        TokenResponse rejected = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, request);

        assertEquals(400, rejected.status());
        assertEquals("invalid_grant", rejected.error());
    }

    @Test
    void anExpiredCodeIsRejected() {
        String code = "expired-code-fixture";
        oauthServer.context.getBean(AuthorizationCodeRepository.class).save(new AuthorizationCodeEntity(Hashes.sha256(code),
            DemoData.CLIENT_ID,
            DemoData.REDIRECT_URI,
            "profile",
            OauthServer.s256(OauthServer.CODE_VERIFIER),
            "S256",
            "",
            DemoData.USERNAME,
            "",
            Instant.now().minusSeconds(1)));

        TokenResponse rejected = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, codeRequest(code));

        assertEquals(400, rejected.status());
        assertEquals("invalid_grant", rejected.error());
    }

    @Test
    void theAuthorizationCodeIsNotSavedInClear() {
        String code = authorizationCode();
        AuthorizationCodeRepository repository = oauthServer.context.getBean(AuthorizationCodeRepository.class);

        assertTrue(repository.findById(code).isEmpty());
        assertTrue(repository.findById(Hashes.sha256(code)).isPresent());
    }

    @Test
    void aRefreshTokenIsRotated() {
        TokenResponse tokens = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, codeRequest(authorizationCode()));
        Map<String, String> refreshRequest = Map.of("grant_type", "refresh_token", "refresh_token", tokens.refreshToken());

        TokenResponse refreshed = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, refreshRequest);

        assertEquals(200, refreshed.status(), refreshed.body().toString());
        assertNotNull(refreshed.accessToken());
        assertNotEquals(tokens.refreshToken(), refreshed.refreshToken());

        // the refresh token which was used no longer works
        TokenResponse reused = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, refreshRequest);
        assertEquals(400, reused.status());
        assertEquals("invalid_grant", reused.error());
    }

    @Test
    void aRefreshTokenNeedsClientAuthentication() {
        TokenResponse tokens = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, codeRequest(authorizationCode()));

        TokenResponse rejected = oauthServer.token(DemoData.CLIENT_ID, "wrong-secret",
            Map.of("grant_type", "refresh_token", "refresh_token", tokens.refreshToken()));

        assertEquals("invalid_client", rejected.error());
    }

    @Test
    void theMetadataDescribesTheAuthorizationServer() {
        Map<?, ?> metadata = oauthServer.get("/.well-known/oauth-authorization-server", Map.class);

        assertEquals(ISSUER, metadata.get("issuer"));
        assertEquals(ISSUER + "/oauth/authorize", metadata.get("authorization_endpoint"));
        assertEquals(ISSUER + "/oauth/token", metadata.get("token_endpoint"));
        assertEquals(List.of("profile", "email"), metadata.get("scopes_supported"));
        assertEquals(List.of("code"), metadata.get("response_types_supported"));
        assertEquals(List.of("S256"), metadata.get("code_challenge_methods_supported"));
        assertTrue(((List<?>) metadata.get("grant_types_supported")).containsAll(List.of("authorization_code", "refresh_token")));
    }

    /**
     * @return An authorization code the demo user granted the demo application for the profile scope
     */
    private static String authorizationCode() {
        String callback = Browser.location(oauthServer.loggedInBrowser().get(OauthServer.authorizeUri(Map.of())));
        String code = Browser.queryParameters(callback).get("code");
        assertNotNull(code, callback);
        return code;
    }

    private static Map<String, String> codeRequest(String code) {
        Map<String, String> request = new LinkedHashMap<>();
        request.put("grant_type", "authorization_code");
        request.put("code", code);
        request.put("redirect_uri", DemoData.REDIRECT_URI);
        request.put("code_verifier", OauthServer.CODE_VERIFIER);
        return request;
    }
}
