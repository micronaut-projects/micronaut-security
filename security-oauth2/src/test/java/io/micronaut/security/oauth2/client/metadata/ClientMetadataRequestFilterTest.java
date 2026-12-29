package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.annotation.ClientFilter;
import io.micronaut.http.annotation.Filter;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class ClientMetadataRequestFilterTest {

    private static final URI VALIDATED = URI.create("https://client.example.org/client-metadata");

    private final ClientMetadataRequests requests = new ClientMetadataRequests();
    private final ClientMetadataRequestFilter filter = new ClientMetadataRequestFilter(requests);

    private static MutableHttpRequest<?> request() {
        return HttpRequest.GET(VALIDATED).accept("application/json");
    }

    private static MutableHttpRequest<?> changedByFilters(MutableHttpRequest<?> request) {
        request
            .header(HttpHeaders.HOST, "virtual-host.example.org")
            .header(HttpHeaders.CONNECTION, "close")
            .bearerAuth("token-fixture-not-a-secret")
            .header(HttpHeaders.COOKIE, "session=fixture")
            .header("x-api-key", "fixture")
            .header(HttpHeaders.USER_AGENT, "fixture");
        request.getParameters().add("api_key", "fixture");
        return request;
    }

    @Test
    void restoresTheValidatedUrlAndKeepsOnlyTheNecessaryHeaders() {
        MutableHttpRequest<?> request = request();
        requests.add(request);
        changedByFilters(request);
        request.uri(URI.create("https://other.example.org/client-metadata?api_key=fixture"));

        filter.filter(request);

        assertEquals(VALIDATED, request.getUri());
        assertEquals(List.of("accept", "connection"),
            request.getHeaders().names().stream().map(name -> name.toLowerCase()).sorted().toList());
        assertEquals("application/json", request.getHeaders().get(HttpHeaders.ACCEPT));
    }

    /**
     * The names of headers are not case-sensitive.
     */
    @Test
    void keepsTheNecessaryHeadersWhateverTheirCase() {
        MutableHttpRequest<?> request = HttpRequest.GET(VALIDATED).header("ACCEPT", "application/json").header("connection", "close");
        requests.add(request);

        filter.filter(request);

        assertEquals(2, request.getHeaders().names().size());
    }

    @Test
    void ignoresOtherRequests() {
        MutableHttpRequest<?> completed = request();
        requests.add(request());
        requests.add(completed);
        requests.remove(completed);
        ignores(request());
        ignores(completed);
    }

    private void ignores(MutableHttpRequest<?> other) {
        MutableHttpRequest<?> request = changedByFilters(other);
        URI uri = request.getUri();

        filter.filter(request);

        assertEquals(uri, request.getUri());
        assertEquals("api_key=fixture", request.getUri().getQuery());
        assertEquals(List.of("accept", "authorization", "connection", "cookie", "host", "user-agent", "x-api-key"),
            request.getHeaders().names().stream().map(name -> name.toLowerCase()).sorted().toList());
    }

    @Test
    void runsLastOnEveryRequest() {
        assertEquals(Ordered.HIGHEST_PRECEDENCE, filter.getOrder());
        assertArrayEquals(new String[] {Filter.MATCH_ALL_PATTERN}, ClientMetadataRequestFilter.class.getAnnotation(ClientFilter.class).value());
    }
}
