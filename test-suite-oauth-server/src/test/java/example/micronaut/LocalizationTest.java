package example.micronaut;

import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The copy of the pages comes from {@code i18n/messages.properties}, in the language the browser asks for. The sample
 * only ships English copy: {@code src/test/resources/i18n/messages_es.properties} translates a few messages for
 * these tests.
 */
class LocalizationTest {

    private static final Map<String, String> ENGLISH = Map.of(HttpHeaders.ACCEPT_LANGUAGE, "en");
    private static final Map<String, String> SPANISH = Map.of(HttpHeaders.ACCEPT_LANGUAGE, "es");

    private static OauthServer oauthServer;

    @BeforeAll
    static void start() {
        oauthServer = new OauthServer();
    }

    @AfterAll
    static void stop() {
        oauthServer.close();
    }

    @Test
    void everyMessageOfAPageIsResolved() {
        Browser browser = oauthServer.loggedInBrowser();
        for (String uri : new String[] {"/", "/applications", "/applications/new", "/consents"}) {
            String html = browser.get(uri, ENGLISH).body();
            assertFalse(html.contains("??"), uri + " has a message without copy: " + html);
        }
        String home = browser.get("/", ENGLISH).body();
        assertTrue(home.contains("<title>Sample OAuth 2.0 authorization server</title>"), home);
        assertTrue(home.contains(">For developers</h2>"), home);
    }

    @Test
    void templatesUseTheLanguageOfTheRequest() {
        String html = oauthServer.browser().get("/login", SPANISH).body();

        assertTrue(html.contains("<html lang=\"es\">"), html);
        assertTrue(html.contains("<title>Iniciar sesión</title>"), html);
        assertTrue(html.contains(">Nombre de usuario</label>"), html);
        // not in the Spanish fixture
        assertTrue(html.contains(">Password</label>"), html);
    }

    @Test
    void messagesWithValuesAreFilledIn() {
        Browser browser = oauthServer.loggedInBrowser();

        String consent = browser.get(Browser.location(browser.get(OauthServer.authorizeUri(Map.of()))), ENGLISH).body();

        assertTrue(consent.contains("<title>Authorize Demo application</title>"), consent);
        assertTrue(consent.contains("Demo application wants to access your account"), consent);
        assertTrue(consent.contains("You will be sent to " + DemoData.REDIRECT_URI), consent);
    }

    @Test
    void formErrorsUseTheLanguageOfTheRequest() {
        Browser browser = oauthServer.loggedInBrowser();
        Map<String, String> form = new LinkedHashMap<>();
        form.put("name", "");
        form.put("redirectUrls", "javascript:alert(1)");
        form.put("csrfToken", browser.csrfToken("/applications/new"));

        HttpResponse<String> english = browser.post("/applications", form, ENGLISH);
        HttpResponse<String> spanish = browser.post("/applications", form, SPANISH);

        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, english.getStatus());
        assertTrue(english.body().contains("<li>Name is required</li>"), english.body());
        assertTrue(english.body().contains("<li>Redirect URL cannot use the javascript scheme: javascript:alert(1)</li>"), english.body());
        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, spanish.getStatus());
        assertTrue(spanish.body().contains("<li>El nombre es obligatorio</li>"), spanish.body());
        assertTrue(spanish.body().contains("<li>La URL de redirección no puede usar el esquema javascript: javascript:alert(1)</li>"), spanish.body());
    }
}
