package example.micronaut;

import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * A minimal stand-in for the browser of a user: it keeps cookies, asks for HTML and does not follow redirects, so a
 * test sees every step of a flow.
 */
final class Browser {

    private static final Pattern CSRF_TOKEN = Pattern.compile("name=\"csrfToken\" value=\"([^\"]*)\"");

    private final BlockingHttpClient client;
    private final Map<String, String> cookies = new LinkedHashMap<>();

    Browser(BlockingHttpClient client) {
        this.client = client;
    }

    HttpResponse<String> get(String uri) {
        return exchange(HttpRequest.GET(uri));
    }

    HttpResponse<String> post(String uri, Map<String, String> form) {
        return exchange(HttpRequest.POST(uri, form).contentType(MediaType.APPLICATION_FORM_URLENCODED_TYPE));
    }

    /**
     * @param uri A URI
     * @param headers Headers to send, for example the language the user prefers
     * @return The response
     */
    HttpResponse<String> get(String uri, Map<String, String> headers) {
        return exchange(HttpRequest.GET(uri).headers(all -> headers.forEach(all::add)));
    }

    HttpResponse<String> post(String uri, Map<String, String> form, Map<String, String> headers) {
        return exchange(HttpRequest.POST(uri, form).contentType(MediaType.APPLICATION_FORM_URLENCODED_TYPE).headers(all -> headers.forEach(all::add)));
    }

    HttpResponse<String> login(String username, String password) {
        return post("/login", Map.of("username", username, "password", password));
    }

    /**
     * @param uri A page with a form
     * @return The CSRF token of the form
     */
    String csrfToken(String uri) {
        return csrfTokenOf(get(uri).body());
    }

    static String csrfTokenOf(String html) {
        Matcher matcher = CSRF_TOKEN.matcher(html);
        if (!matcher.find()) {
            throw new AssertionError("The page has no CSRF token");
        }
        return matcher.group(1);
    }

    /**
     * @param response A redirect
     * @return The path and query the response redirects to
     */
    static String location(HttpResponse<?> response) {
        String location = response.getHeaders().get(HttpHeaders.LOCATION);
        if (location == null) {
            throw new AssertionError("The response has no Location header. Status: " + response.getStatus());
        }
        return location;
    }

    /**
     * @param uri A URI
     * @return The parameters of its query
     */
    static Map<String, String> queryParameters(String uri) {
        Map<String, String> parameters = new LinkedHashMap<>();
        int index = uri.indexOf('?');
        if (index < 0) {
            return parameters;
        }
        for (String pair : uri.substring(index + 1).split("&")) {
            int equals = pair.indexOf('=');
            String name = equals < 0 ? pair : pair.substring(0, equals);
            String value = equals < 0 ? "" : pair.substring(equals + 1);
            parameters.put(URLDecoder.decode(name, StandardCharsets.UTF_8), URLDecoder.decode(value, StandardCharsets.UTF_8));
        }
        return parameters;
    }

    private HttpResponse<String> exchange(MutableHttpRequest<?> request) {
        // what a browser sends when it navigates. The login endpoint of Micronaut Security does not produce HTML, so it is not matched without the wildcard
        request.header(HttpHeaders.ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8");
        if (!cookies.isEmpty()) {
            request.header(HttpHeaders.COOKIE, cookies.entrySet().stream()
                .map(cookie -> cookie.getKey() + "=" + cookie.getValue())
                .collect(Collectors.joining("; ")));
        }
        HttpResponse<String> response;
        try {
            response = client.exchange(request, String.class);
        } catch (HttpClientResponseException e) {
            @SuppressWarnings("unchecked")
            HttpResponse<String> errorResponse = (HttpResponse<String>) e.getResponse();
            response = errorResponse;
        }
        for (String setCookie : response.getHeaders().getAll(HttpHeaders.SET_COOKIE)) {
            String pair = setCookie.split(";", 2)[0];
            int equals = pair.indexOf('=');
            if (equals > 0) {
                cookies.put(pair.substring(0, equals), pair.substring(equals + 1));
            }
        }
        return response;
    }
}
