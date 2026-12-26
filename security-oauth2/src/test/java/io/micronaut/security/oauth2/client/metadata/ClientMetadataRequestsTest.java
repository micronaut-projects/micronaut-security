package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClientMetadataRequestsTest {

    private static final URI URL = URI.create("https://client.example.org/a%20b");

    private static final Object CHANNEL = new Object();

    private final ClientMetadataRequests requests = new ClientMetadataRequests();

    private static MutableHttpRequest<?> sent(URI url, Object channel) {
        MutableHttpRequest<?> request = HttpRequest.GET(url);
        request.setAttribute(ClientMetadataRequests.CHANNEL, channel);
        return request;
    }

    @Test
    void knowsARequestByItsInstanceWhileItIsInFlight() {
        MutableHttpRequest<?> request = sent(URL, CHANNEL);
        requests.add(request);
        assertEquals(URL, requests.find(CHANNEL, true, "client.example.org", 443, "/a%20b"));
        request.uri(URI.create("https://other.example.org/"));
        assertEquals(URL, requests.url(request));
        assertNull(requests.url(HttpRequest.GET(URL)));

        requests.remove(request);
        assertNull(requests.url(request));
        assertFalse(requests.isExpected("client.example.org", 443));
        assertNull(requests.find(CHANNEL, true, "client.example.org", 443, "/a%20b"));
    }

    @Test
    void aUrlIsExpectedUntilTheLastRequestForItCompletes() {
        MutableHttpRequest<?> first = HttpRequest.GET(URL);
        requests.add(first);
        requests.add(HttpRequest.GET(URL));
        requests.remove(first);
        assertTrue(requests.isExpected("client.example.org", 443));
    }

    @ParameterizedTest
    @CsvSource({
        "https://client.example.org/m, true, client.example.org, 443, /m, true",
        "https://client.example.org:443/m, true, client.example.org, 443, /m, true",
        "https://client.example.org:8443/m, true, client.example.org, 8443, /m, true",
        "http://client.example.org/m, false, client.example.org, 80, /m, true",
        "http://[::1]:8080/m, false, [::1], 8080, /m, true",
        "https://client.example.org/m, false, client.example.org, 443, /m, false",
        "http://client.example.org/m, true, client.example.org, 80, /m, false",
        "https://client.example.org/m, true, other.example.org, 443, /m, false",
        "https://client.example.org/m, true, client.example.org, 80, /m, false",
        "https://client.example.org:8443/m, true, client.example.org, 443, /m, false",
        "https://client.example.org/m, true, client.example.org, 443, /m?a=b, false",
        "https://client.example.org/m, true, client.example.org, 443, /other, false"
    })
    void findsTheUrlOfARequest(URI url, boolean secure, String host, int port, String target, boolean found) {
        requests.add(sent(url, CHANNEL));
        requests.add(sent(URI.create("https://client.example.org/other"), new Object()));
        assertEquals(found ? url : null, requests.find(CHANNEL, secure, host, port, target));
    }

    /**
     * What is written on a connection is checked against the one request sent on it, and nothing else.
     */
    @Test
    void findsOnlyTheRequestSentOnTheChannel() {
        URI other = URI.create("https://client.example.org/other");
        requests.add(HttpRequest.GET(other));
        assertNull(requests.find(CHANNEL, true, "client.example.org", 443, "/other"));
        requests.add(sent(other, new Object()));
        assertNull(requests.find(CHANNEL, true, "client.example.org", 443, "/other"));

        requests.add(sent(URL, CHANNEL));
        assertEquals(URL, requests.find(CHANNEL, true, "client.example.org", 443, "/a%20b"));
        assertNull(requests.find(CHANNEL, true, "client.example.org", 443, "/other"));

        // two requests on one connection: which one is written cannot be told
        requests.add(sent(URL, CHANNEL));
        assertNull(requests.find(CHANNEL, true, "client.example.org", 443, "/a%20b"));
    }

    @ParameterizedTest
    @CsvSource({
        "https://client.example.org/m, client.example.org",
        "https://client.example.org:443/m, client.example.org",
        "http://client.example.org:80/m, client.example.org",
        "http://client.example.org:443/m, client.example.org:443",
        "https://client.example.org:8443/m, client.example.org:8443",
        "http://[::1]:8080/m, [::1]:8080"
    })
    void hostHeader(URI url, String expected) {
        assertEquals(expected, ClientMetadataRequests.hostHeader(url));
    }
}
