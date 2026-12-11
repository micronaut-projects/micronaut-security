package example.micronaut;

import example.micronaut.OauthServer.TokenResponse;
import example.micronaut.application.OauthApplicationEntity;
import example.micronaut.application.OauthApplicationRepository;
import example.micronaut.authorization.ConsentEntity;
import example.micronaut.authorization.ConsentService;
import example.micronaut.user.UserEntity;
import example.micronaut.user.UserRepository;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.security.password.PasswordEncoder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Registering applications, who can manage them, and withdrawing the authorization a user gave one.
 */
class ApplicationsTest {

    private static final String OTHER_USERNAME = "watson";
    private static final String OTHER_PASSWORD = "afghanistan";
    private static final String REDIRECT_URI = "https://client.example.com/callback";
    private static final Pattern CLIENT_ID = Pattern.compile("id=\"client-id\">([^<]+)<");
    private static final Pattern CLIENT_SECRET = Pattern.compile("id=\"client-secret\">([^<]+)<");

    private static OauthServer oauthServer;
    private static OauthApplicationRepository applicationRepository;
    private static ConsentService consentService;

    @BeforeAll
    static void setup() {
        oauthServer = new OauthServer();
        applicationRepository = oauthServer.context.getBean(OauthApplicationRepository.class);
        consentService = oauthServer.context.getBean(ConsentService.class);
        oauthServer.context.getBean(UserRepository.class)
            .save(new UserEntity(OTHER_USERNAME, oauthServer.context.getBean(PasswordEncoder.class).encode(OTHER_PASSWORD)));
    }

    @AfterAll
    static void cleanup() {
        oauthServer.close();
    }

    @Test
    void anAnonymousUserIsSentToTheLoginPage() {
        HttpResponse<String> response = oauthServer.browser().get("/applications");

        assertEquals(HttpStatus.SEE_OTHER, response.getStatus());
        assertEquals("/login", Browser.location(response));
    }

    @Test
    void wrongCredentialsDoNotLogIn() {
        Browser browser = oauthServer.browser();

        HttpResponse<String> login = browser.login(DemoData.USERNAME, "wrong-password");

        assertEquals("/login/authFailed", Browser.location(login));
        assertEquals("/login", Browser.location(browser.get("/applications")));
    }

    @Test
    void loggingOutEndsTheSession() {
        Browser browser = oauthServer.loggedInBrowser();
        String csrfToken = browser.csrfToken("/applications");

        assertEquals(HttpStatus.FORBIDDEN, browser.post("/logout", Map.of()).getStatus());
        assertEquals(HttpStatus.OK, browser.get("/applications").getStatus());

        assertEquals("/", Browser.location(browser.post("/logout", Map.of("csrfToken", csrfToken))));
        assertEquals("/login", Browser.location(browser.get("/applications")));
    }

    @Test
    void aRegisteredApplicationGetsCredentialsAndTheSecretIsSavedHashed() {
        Browser browser = oauthServer.loggedInBrowser();

        HttpResponse<String> created = register(browser, form("Confidential application", false));

        assertEquals(HttpStatus.CREATED, created.getStatus());
        String clientId = group(CLIENT_ID, created.body());
        String clientSecret = group(CLIENT_SECRET, created.body());
        OauthApplicationEntity saved = applicationRepository.findById(clientId).orElseThrow();
        assertEquals(DemoData.USERNAME, saved.owner());
        assertEquals(Hashes.sha256(clientSecret), saved.clientSecretHash());
        assertEquals(List.of(REDIRECT_URI), saved.redirectUrlList());
        // the secret is shown once: the list of applications does not have it
        String list = browser.get("/applications").body();
        assertTrue(list.contains(clientId));
        assertFalse(list.contains(clientSecret));

        // the application can use its credentials
        TokenResponse tokens = oauthServer.token(clientId, clientSecret, codeRequest(authorizationCode(browser, clientId)));
        assertEquals(200, tokens.status(), tokens.body().toString());
        assertNotNull(tokens.accessToken());
    }

    @Test
    void aPublicClientHasNoSecretAndUsesPkce() {
        Browser browser = oauthServer.loggedInBrowser();

        HttpResponse<String> created = register(browser, form("Public application", true));

        String clientId = group(CLIENT_ID, created.body());
        assertFalse(CLIENT_SECRET.matcher(created.body()).find());
        assertNull(applicationRepository.findById(clientId).orElseThrow().clientSecretHash());

        Map<String, String> wrongVerifier = codeRequest(authorizationCode(browser, clientId));
        wrongVerifier.put("client_id", clientId);
        wrongVerifier.put("code_verifier", "b".repeat(43));
        assertEquals("invalid_grant", oauthServer.token(wrongVerifier).error());

        Map<String, String> request = codeRequest(authorizationCode(browser, clientId));
        request.put("client_id", clientId);
        TokenResponse tokens = oauthServer.token(request);
        assertEquals(200, tokens.status(), tokens.body().toString());
        assertNotNull(tokens.accessToken());
    }

    @Test
    void aCodeCannotBeRedeemedByAnotherClient() {
        Browser browser = oauthServer.loggedInBrowser();
        String clientId = group(CLIENT_ID, register(browser, form("Victim application", true)).body());
        String code = authorizationCode(browser, clientId);

        Map<String, String> request = codeRequest(code);
        request.put("redirect_uri", REDIRECT_URI);
        TokenResponse rejected = oauthServer.token(DemoData.CLIENT_ID, DemoData.CLIENT_SECRET, request);

        assertEquals(400, rejected.status());
        assertEquals("invalid_grant", rejected.error());
    }

    @Test
    void anInvalidFormIsRejected() {
        Browser browser = oauthServer.loggedInBrowser();
        long before = applicationRepository.count();
        Map<String, String> form = form("", false);
        form.put("privacyPolicyUrl", "javascript:alert(1)");
        form.put("redirectUrls", "/relative\nhttps://client.example.com/callback#fragment\njavascript:alert(1)");

        HttpResponse<String> response = register(browser, form);

        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, response.getStatus());
        assertTrue(response.body().contains("Privacy policy URL must be an http or https URL"));
        assertTrue(response.body().contains("Redirect URL must be absolute and must not have a fragment: /relative"));
        assertTrue(response.body().contains("Redirect URL cannot use the javascript scheme"));
        assertEquals(before, applicationRepository.count());
    }

    @Test
    void theRegistrationFormIsProtectedAgainstCsrf() {
        Browser browser = oauthServer.loggedInBrowser();
        long before = applicationRepository.count();

        HttpResponse<String> response = browser.post("/applications", form("Forged application", false));

        assertEquals(HttpStatus.FORBIDDEN, response.getStatus());
        assertEquals(before, applicationRepository.count());
    }

    @Test
    void onlyTheOwnerManagesAnApplication() {
        Browser owner = oauthServer.loggedInBrowser();
        String clientId = group(CLIENT_ID, register(owner, form("Owned application", false)).body());
        Browser other = oauthServer.browser();
        other.login(OTHER_USERNAME, OTHER_PASSWORD);
        String csrfToken = other.csrfToken("/applications/new");

        assertFalse(other.get("/applications").body().contains(clientId));
        assertEquals(HttpStatus.NOT_FOUND, other.get("/applications/" + clientId + "/edit").getStatus());
        Map<String, String> update = form("Taken over", false);
        update.put("redirectUrls", "https://attacker.example.com/callback");
        update.put("csrfToken", csrfToken);
        assertEquals(HttpStatus.NOT_FOUND, other.post("/applications/" + clientId, update).getStatus());
        assertEquals(HttpStatus.NOT_FOUND, other.post("/applications/" + clientId + "/delete", Map.of("csrfToken", csrfToken)).getStatus());

        OauthApplicationEntity saved = applicationRepository.findById(clientId).orElseThrow();
        assertEquals("Owned application", saved.name());
        assertEquals(List.of(REDIRECT_URI), saved.redirectUrlList());
    }

    @Test
    void theOwnerEditsAndDeletesAnApplication() {
        Browser browser = oauthServer.loggedInBrowser();
        HttpResponse<String> created = register(browser, form("First name", false));
        String clientId = group(CLIENT_ID, created.body());
        String secretHash = applicationRepository.findById(clientId).orElseThrow().clientSecretHash();
        String editUri = "/applications/" + clientId + "/edit";
        assertTrue(browser.get(editUri).body().contains("First name"));

        Map<String, String> update = form("Second name", false);
        update.put("redirectUrls", REDIRECT_URI + "\nhttps://client.example.com/other");
        update.put("csrfToken", browser.csrfToken(editUri));
        HttpResponse<String> updated = browser.post("/applications/" + clientId, update);

        assertEquals("/applications", Browser.location(updated));
        OauthApplicationEntity saved = applicationRepository.findById(clientId).orElseThrow();
        assertEquals("Second name", saved.name());
        assertEquals(List.of(REDIRECT_URI, "https://client.example.com/other"), saved.redirectUrlList());
        assertEquals(secretHash, saved.clientSecretHash());

        // deleting the application also deletes the authorization users gave it
        consentService.grant(DemoData.USERNAME, clientId, List.of("profile"));
        HttpResponse<String> deleted = browser.post("/applications/" + clientId + "/delete", Map.of("csrfToken", browser.csrfToken("/applications")));

        assertEquals("/applications", Browser.location(deleted));
        assertTrue(applicationRepository.findById(clientId).isEmpty());
        assertFalse(consentService.isGranted(DemoData.USERNAME, clientId, List.of("profile")));
        assertEquals(HttpStatus.BAD_REQUEST, browser.get(OauthServer.authorizeUri(Map.of("client_id", clientId, "redirect_uri", REDIRECT_URI))).getStatus());
    }

    @Test
    void withdrawingAnAuthorizationRevokesTheRefreshTokens() {
        Browser browser = oauthServer.loggedInBrowser();
        HttpResponse<String> created = register(browser, form("Revoked application", false));
        String clientId = group(CLIENT_ID, created.body());
        String clientSecret = group(CLIENT_SECRET, created.body());
        TokenResponse tokens = oauthServer.token(clientId, clientSecret, codeRequest(authorizationCode(browser, clientId)));
        ConsentEntity consent = consentService.findByUsername(DemoData.USERNAME).stream()
            .filter(candidate -> candidate.clientId().equals(clientId))
            .findFirst()
            .orElseThrow();
        String revokeUri = "/consents/" + consent.id() + "/revoke";
        assertTrue(browser.get("/consents").body().contains("Revoked application"));

        // another user cannot withdraw it
        Browser other = oauthServer.browser();
        other.login(OTHER_USERNAME, OTHER_PASSWORD);
        assertEquals(HttpStatus.NOT_FOUND, other.post(revokeUri, Map.of("csrfToken", other.csrfToken("/applications/new"))).getStatus());
        assertTrue(consentService.isGranted(DemoData.USERNAME, clientId, List.of("profile")));

        HttpResponse<String> revoked = browser.post(revokeUri, Map.of("csrfToken", browser.csrfToken("/consents")));

        assertEquals("/consents", Browser.location(revoked));
        assertFalse(consentService.isGranted(DemoData.USERNAME, clientId, List.of("profile")));
        TokenResponse refreshed = oauthServer.token(clientId, clientSecret, Map.of("grant_type", "refresh_token", "refresh_token", tokens.refreshToken()));
        assertEquals(400, refreshed.status());
        assertEquals("invalid_grant", refreshed.error());
        // the application has to ask again
        String next = Browser.location(browser.get(OauthServer.authorizeUri(Map.of("client_id", clientId, "redirect_uri", REDIRECT_URI))));
        assertTrue(next.startsWith("/consent?"), next);
    }

    private static HttpResponse<String> register(Browser browser, Map<String, String> form) {
        form.put("csrfToken", browser.csrfToken("/applications/new"));
        return browser.post("/applications", form);
    }

    private static Map<String, String> form(String name, boolean publicClient) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("name", name);
        form.put("redirectUrls", REDIRECT_URI);
        form.put("homepageUrl", "https://client.example.com");
        if (publicClient) {
            form.put("publicClient", "true");
        }
        return form;
    }

    /**
     * The user allows the application to access the profile scope, on the consent page if they did not do it before.
     *
     * @return The authorization code
     */
    private static String authorizationCode(Browser browser, String clientId) {
        String authorizeUri = OauthServer.authorizeUri(Map.of("client_id", clientId, "redirect_uri", REDIRECT_URI));
        String location = Browser.location(browser.get(authorizeUri));
        if (location.startsWith("/consent?")) {
            HttpResponse<String> allowed = browser.post(location, Map.of("decision", "allow", "csrfToken", browser.csrfToken(location)));
            location = Browser.location(browser.get(Browser.location(allowed)));
        }
        String code = Browser.queryParameters(location).get("code");
        assertNotNull(code, location);
        return code;
    }

    private static Map<String, String> codeRequest(String code) {
        Map<String, String> request = new LinkedHashMap<>();
        request.put("grant_type", "authorization_code");
        request.put("code", code);
        request.put("redirect_uri", REDIRECT_URI);
        request.put("code_verifier", OauthServer.CODE_VERIFIER);
        return request;
    }

    private static String group(Pattern pattern, String html) {
        Matcher matcher = pattern.matcher(html);
        assertTrue(matcher.find(), "The page does not match " + pattern);
        return matcher.group(1);
    }
}
