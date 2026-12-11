package example.micronaut;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Starts the sample for a test class, with its own in-memory database, and plays the parts of the user's browser and
 * of the OAuth 2.0 client.
 */
final class OauthServer implements AutoCloseable {

    /**
     * A PKCE code verifier. It is a fixture of the tests, not a secret.
     */
    static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    final EmbeddedServer server;
    final ApplicationContext context;
    private final HttpClient httpClient;
    private final BlockingHttpClient client;

    OauthServer() {
        this.server = ApplicationContext.run(EmbeddedServer.class, Map.of(
            "datasources.default.url", "jdbc:h2:mem:" + UUID.randomUUID() + ";LOCK_TIMEOUT=10000;DB_CLOSE_ON_EXIT=FALSE"));
        this.context = server.getApplicationContext();
        DefaultHttpClientConfiguration configuration = new DefaultHttpClientConfiguration();
        configuration.setFollowRedirects(false);
        this.httpClient = HttpClient.create(server.getURL(), configuration);
        this.client = httpClient.toBlocking();
    }

    Browser browser() {
        return new Browser(client);
    }

    /**
     * @return A browser in which the demo user is logged in
     */
    Browser loggedInBrowser() {
        Browser browser = browser();
        browser.login(DemoData.USERNAME, DemoData.PASSWORD);
        return browser;
    }

    /**
     * @param parameters Parameters which replace or add to those of a valid authorization request of the demo application
     * @return The URI of the authorization request
     */
    static String authorizeUri(Map<String, String> parameters) {
        Map<String, String> all = new LinkedHashMap<>();
        all.put("response_type", "code");
        all.put("client_id", DemoData.CLIENT_ID);
        all.put("redirect_uri", DemoData.REDIRECT_URI);
        all.put("scope", "profile");
        all.put("state", "af0ifjsldkj");
        all.put("code_challenge", s256(CODE_VERIFIER));
        all.put("code_challenge_method", "S256");
        all.putAll(parameters);
        StringBuilder uri = new StringBuilder("/oauth/authorize?");
        all.forEach((name, value) -> {
            if (value != null) {
                uri.append(name).append('=').append(java.net.URLEncoder.encode(value, StandardCharsets.UTF_8)).append('&');
            }
        });
        return uri.substring(0, uri.length() - 1);
    }

    /**
     * Calls the token endpoint as a confidential client which authenticates with HTTP Basic.
     *
     * @param clientId The client identifier
     * @param clientSecret The client secret
     * @param form The parameters of the token request
     * @return The response, successful or not
     */
    TokenResponse token(String clientId, String clientSecret, Map<String, String> form) {
        return token(HttpRequest.POST("/oauth/token", form)
            .contentType(MediaType.APPLICATION_FORM_URLENCODED_TYPE)
            .basicAuth(clientId, clientSecret));
    }

    /**
     * Calls the token endpoint without client authentication, as a public client does.
     *
     * @param form The parameters of the token request
     * @return The response, successful or not
     */
    TokenResponse token(Map<String, String> form) {
        return token(HttpRequest.POST("/oauth/token", form).contentType(MediaType.APPLICATION_FORM_URLENCODED_TYPE));
    }

    <T> T get(String uri, Class<T> type) {
        return client.retrieve(HttpRequest.GET(uri), type);
    }

    static String s256(String codeVerifier) {
        try {
            return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(codeVerifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() {
        httpClient.close();
        server.close();
    }

    @SuppressWarnings("unchecked")
    private TokenResponse token(HttpRequest<?> request) {
        try {
            HttpResponse<Map> response = client.exchange(request, Map.class);
            return new TokenResponse(response.getStatus().getCode(), response.body());
        } catch (HttpClientResponseException e) {
            return new TokenResponse(e.getStatus().getCode(), e.getResponse().getBody(Map.class).orElse(Map.of()));
        }
    }

    /**
     * The response of the token endpoint.
     *
     * @param status The HTTP status code
     * @param body The JSON body
     */
    record TokenResponse(int status, Map<String, Object> body) {

        String accessToken() {
            return (String) body.get("access_token");
        }

        String refreshToken() {
            return (String) body.get("refresh_token");
        }

        String error() {
            return (String) body.get("error");
        }
    }
}
