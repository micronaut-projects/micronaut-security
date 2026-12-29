package io.micronaut.security.oauth2.client.metadata;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.client.HttpClient;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import reactor.core.Disposable;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RecyclingHttpClientTest {

    private final List<HttpClient> clients = new ArrayList<>();
    private RuntimeException failure;
    private Mono<HttpResponse<byte[]>> response = Mono.just(HttpResponse.ok());
    private final RecyclingHttpClient client = new RecyclingHttpClient(() -> {
        if (failure != null) {
            throw failure;
        }
        HttpClient httpClient = mock(HttpClient.class);
        when(httpClient.exchange(any(HttpRequest.class), eq(byte[].class))).thenAnswer(invocation -> response);
        clients.add(httpClient);
        return httpClient;
    });

    private Mono<HttpResponse<byte[]>> exchange(String host) {
        return client.exchange(HttpRequest.GET("https://" + host + "/client-metadata"));
    }

    private void fetchHosts(int from, int to) {
        for (int i = from; i < to; i++) {
            assertTrue(exchange("h" + i + ".test").blockOptional().isPresent());
        }
    }

    @Test
    void replacesTheClientOnlyForANewHostBeyondTheLimit() {
        fetchHosts(0, RecyclingHttpClient.MAX_HOSTS);
        fetchHosts(0, RecyclingHttpClient.MAX_HOSTS);
        assertEquals(1, clients.size());
        verify(clients.getFirst(), never()).close();

        fetchHosts(RecyclingHttpClient.MAX_HOSTS, RecyclingHttpClient.MAX_HOSTS + 1);
        assertEquals(2, clients.size());
        verify(clients.getFirst()).close();
        verify(clients.getLast(), never()).close();

        fetchHosts(0, RecyclingHttpClient.MAX_HOSTS - 1);
        assertEquals(2, clients.size());
    }

    /**
     * The connection pools are not shared by these either.
     */
    @Test
    void countsCaseVariantsAndPortsAsHosts() {
        fetchHosts(0, RecyclingHttpClient.MAX_HOSTS);
        exchange("H0.test").block();
        assertEquals(2, clients.size());
        fetchHosts(1, RecyclingHttpClient.MAX_HOSTS);
        exchange("h1.test:8443").block();
        assertEquals(3, clients.size());
    }

    @Test
    void closesAReplacedClientWhenItsRequestsComplete() {
        Sinks.One<HttpResponse<byte[]>> pending = Sinks.one();
        response = pending.asMono();
        Disposable first = exchange("h0.test").subscribe();
        Disposable second = exchange("h0.test").subscribe();
        response = Mono.just(HttpResponse.ok());
        fetchHosts(1, RecyclingHttpClient.MAX_HOSTS + 1);
        assertEquals(2, clients.size());
        verify(clients.getFirst(), never()).close();

        first.dispose();
        verify(clients.getFirst(), never()).close();
        second.dispose();
        verify(clients.getFirst(), times(1)).close();
    }

    @Test
    void limitsTheRequestsInFlightAndReleasesThem() {
        response = Mono.never();
        List<Disposable> requests = new ArrayList<>();
        for (int i = 0; i < RecyclingHttpClient.MAX_REQUESTS; i++) {
            requests.add(exchange("h.test").subscribe());
        }
        response = Mono.just(HttpResponse.ok());
        Logger logger = (Logger) LoggerFactory.getLogger(RecyclingHttpClient.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            for (int i = 0; i < 5; i++) {
                assertFalse(exchange("h.test").blockOptional().isPresent());
            }
        } finally {
            logger.detachAppender(appender);
        }
        assertEquals(List.of("Too many requests for client metadata documents are in flight"),
            appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList());
        requests.getFirst().dispose();
        assertTrue(exchange("h.test").blockOptional().isPresent());
    }

    @Test
    void releasesFailedRequests() {
        response = Mono.error(new IllegalStateException("failed"));
        for (int i = 0; i < RecyclingHttpClient.MAX_REQUESTS + 1; i++) {
            assertThrows(IllegalStateException.class, () -> exchange("h.test").block());
        }
        when(clients.getFirst().exchange(any(HttpRequest.class), eq(byte[].class))).thenThrow(new IllegalArgumentException("thrown"));
        for (int i = 0; i < RecyclingHttpClient.MAX_REQUESTS + 1; i++) {
            assertThrows(IllegalArgumentException.class, () -> exchange("h.test").block());
        }
    }

    @Test
    void releasesRequestsWhoseClientCannotBeCreated() {
        fetchHosts(0, RecyclingHttpClient.MAX_HOSTS);
        failure = new IllegalStateException("failed");
        for (int i = 0; i < RecyclingHttpClient.MAX_REQUESTS + 1; i++) {
            assertThrows(IllegalStateException.class, () -> exchange("new.test").block());
        }
        failure = null;
        assertTrue(exchange("new.test").blockOptional().isPresent());
        verify(clients.getFirst()).close();
    }

    @Test
    void sendsNothingOnceClosed() {
        client.close();
        verify(clients.getFirst()).close();
        for (int i = 0; i < RecyclingHttpClient.MAX_REQUESTS + 1; i++) {
            assertFalse(exchange("h" + i + ".test").blockOptional().isPresent());
        }
        assertEquals(1, clients.size());
        verify(clients.getFirst(), never()).exchange(any(HttpRequest.class), eq(byte[].class));
    }

    @Test
    void closesAReplacedClientInUseAfterItIsClosed() {
        response = Mono.never();
        Disposable pending = exchange("h0.test").subscribe();
        response = Mono.just(HttpResponse.ok());
        fetchHosts(1, RecyclingHttpClient.MAX_HOSTS + 1);
        client.close();
        verify(clients.getFirst(), never()).close();
        verify(clients.getLast()).close();
        pending.dispose();
        verify(clients.getFirst()).close();
    }
}
