package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.BeanCreatedEvent;
import io.micronaut.context.event.BeanCreatedEventListener;
import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.netty.DefaultHttpClient;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests of the client identifier validation, and tests of how the default clients are wired.
 */
class DefaultReactiveClientMetadataHttpClientTest {

    @ParameterizedTest
    @ValueSource(strings = {
        "https://example.org/client-metadata.json",
        "https://example.org/a/b.json",
        "https://example.org:8443/client-metadata",
        "https://example.org/client-metadata?version=1",
        "HTTPS://example.org/client-metadata",
        "Http://example.org/client-metadata",
        "http://localhost:8080/client-metadata",
        "http://[::1]/client-metadata",
        "https://example.org/.well-known/client-metadata",
        "https://example.org/a..b",
        "https://example.org/...",
        "https://example.org/.hidden/",
        "https://example.org/client-metadata/"
    })
    void acceptsClientMetadataDocumentUrls(String clientId) {
        assertNull(DefaultReactiveClientMetadataHttpClient.validateClientMetadataDocumentUrl(clientId));
    }

    @ParameterizedTest
    @MethodSource("invalidClientIdentifiers")
    void rejectsClientIdentifiersWhichAreNotClientMetadataDocumentUrls(String clientId, String expectedMessage) {
        assertEquals(expectedMessage, DefaultReactiveClientMetadataHttpClient.validateClientMetadataDocumentUrl(clientId));
    }

    @ParameterizedTest
    @NullSource
    void rejectsNullClientIdentifier(String clientId) {
        assertEquals("The client identifier is empty; it must be the URL of the client metadata document",
            DefaultReactiveClientMetadataHttpClient.validateClientMetadataDocumentUrl(clientId));
    }

    static Stream<Arguments> invalidClientIdentifiers() {
        String notUrl = "The client identifier is not a valid URL; it must be the URL of the client metadata document";
        String notHttp = "The client identifier must be an absolute http or https URL";
        String noHost = "The client identifier URL has no host";
        String noPath = "The client identifier URL has no path; the client metadata document must be published at a path such as /client-metadata.json";
        String dotSegment = "The client identifier URL must not contain '.' or '..' path segments";
        return Stream.of(
            Arguments.of("", "The client identifier is empty; it must be the URL of the client metadata document"),
            Arguments.of("   ", notUrl),
            Arguments.of("not a url", notUrl),
            Arguments.of("https://example.org\\client-metadata", notUrl),
            Arguments.of("client-id", notHttp),
            Arguments.of("/oauth/client-metadata", notHttp),
            Arguments.of("file:///etc/passwd", notHttp),
            Arguments.of("ftp://example.org/client-metadata", notHttp),
            Arguments.of("https:///client-metadata", noHost),
            Arguments.of("https://:443/client-metadata", noHost),
            Arguments.of("https://user:password@example.org/client-metadata", "The client identifier URL must not contain user information"),
            Arguments.of("https://example.org/client-metadata#fragment", "The client identifier URL must not contain a fragment"),
            Arguments.of("https://example.org/client-metadata#", "The client identifier URL must not contain a fragment"),
            Arguments.of("https://example.org", noPath),
            Arguments.of("https://example.org/", noPath),
            Arguments.of("https://example.org?version=1", noPath),
            Arguments.of("https://example.org/./client-metadata", dotSegment),
            Arguments.of("https://example.org/oauth/../client-metadata", dotSegment),
            Arguments.of("https://example.org/oauth/%2e%2e/client-metadata", dotSegment),
            Arguments.of("https://example.org/oauth/%2E/client-metadata", dotSegment),
            Arguments.of("https://example.org/a%2F..%2Fb", dotSegment),
            Arguments.of("https://example.org/oauth/..", dotSegment),
            Arguments.of("https://example.org/oauth/.", dotSegment)
        );
    }

    @Test
    void capsTheLimitsOfTheDefaultConfiguration() {
        HttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        HttpClientConfiguration configuration = DefaultReactiveClientMetadataHttpClient.clientConfiguration(defaultConfiguration);

        assertFalse(configuration.isFollowRedirects());
        assertEquals(64 * 1024, configuration.getMaxContentLength());
        assertEquals(Optional.of(Duration.ofSeconds(3)), configuration.getConnectTimeout());
        assertEquals(Optional.of(Duration.ofSeconds(3)), configuration.getReadTimeout());
        assertEquals(Duration.ofSeconds(5), configuration.getRequestTimeout());
        assertEquals(Optional.of(Duration.ofSeconds(5)), configuration.getConnectionPoolIdleTimeout());

        // the default configuration is not modified
        assertEquals(HttpClientConfiguration.DEFAULT_MAX_CONTENT_LENGTH, defaultConfiguration.getMaxContentLength());
        assertEquals(Optional.of(Duration.ofSeconds(HttpClientConfiguration.DEFAULT_READ_TIMEOUT_SECONDS)), defaultConfiguration.getReadTimeout());
        assertTrue(defaultConfiguration.getConnectTimeout().isEmpty());
        assertNull(defaultConfiguration.getRequestTimeout());
        assertTrue(defaultConfiguration.getConnectionPoolIdleTimeout().isEmpty());
    }

    @Test
    void keepsStricterLimitsOfTheDefaultConfiguration() {
        HttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        defaultConfiguration.setMaxContentLength(1024);
        defaultConfiguration.setConnectTimeout(Duration.ofMillis(500));
        defaultConfiguration.setReadTimeout(Duration.ofSeconds(1));
        defaultConfiguration.setRequestTimeout(Duration.ofSeconds(2));
        defaultConfiguration.setConnectionPoolIdleTimeout(Duration.ofSeconds(1));

        HttpClientConfiguration configuration = DefaultReactiveClientMetadataHttpClient.clientConfiguration(defaultConfiguration);

        assertEquals(1024, configuration.getMaxContentLength());
        assertEquals(Optional.of(Duration.ofMillis(500)), configuration.getConnectTimeout());
        assertEquals(Optional.of(Duration.ofSeconds(1)), configuration.getReadTimeout());
        assertEquals(Duration.ofSeconds(2), configuration.getRequestTimeout());
        assertEquals(Optional.of(Duration.ofSeconds(1)), configuration.getConnectionPoolIdleTimeout());
    }

    @Test
    void capsLooserOrDisabledLimitsOfTheDefaultConfiguration() {
        HttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        defaultConfiguration.setMaxContentLength(-1);
        defaultConfiguration.setConnectTimeout(Duration.ZERO);
        defaultConfiguration.setReadTimeout(Duration.ofSeconds(-1));
        defaultConfiguration.setRequestTimeout(Duration.ofMinutes(1));
        defaultConfiguration.setConnectionPoolIdleTimeout(Duration.ofMinutes(1));

        HttpClientConfiguration configuration = DefaultReactiveClientMetadataHttpClient.clientConfiguration(defaultConfiguration);

        assertEquals(64 * 1024, configuration.getMaxContentLength());
        assertEquals(Optional.of(Duration.ofSeconds(3)), configuration.getConnectTimeout());
        assertEquals(Optional.of(Duration.ofSeconds(3)), configuration.getReadTimeout());
        assertEquals(Duration.ofSeconds(5), configuration.getRequestTimeout());
        assertEquals(Optional.of(Duration.ofSeconds(5)), configuration.getConnectionPoolIdleTimeout());
    }

    /**
     * The HTTP client is created from a capped copy of the default client configuration, never follows redirects, and
     * is closed when the bean is destroyed.
     */
    @Test
    void createsNonRedirectingClientFromDefaultConfigurationAndClosesIt() {
        Map<String, Object> config = Map.of(
            "spec.name", "DefaultReactiveClientMetadataHttpClientTestWiring",
            "micronaut.http.client.read-timeout", "7s",
            "micronaut.http.client.max-content-length", "1KB");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            CreatedClients createdClients = ctx.getBean(CreatedClients.class);
            int before = createdClients.clients.size();
            assertInstanceOf(DefaultReactiveClientMetadataHttpClient.class, ctx.getBean(ReactiveClientMetadataHttpClient.class));
            assertEquals(before + 1, createdClients.clients.size());
            DefaultHttpClient client = assertInstanceOf(DefaultHttpClient.class, createdClients.clients.getLast());
            // a stricter setting of the default configuration is kept, a looser one is capped
            assertEquals(1024, client.getConfiguration().getMaxContentLength());
            assertEquals(Optional.of(Duration.ofSeconds(3)), client.getConfiguration().getReadTimeout());
            assertFalse(client.getConfiguration().isFollowRedirects());
            // the shared default configuration is not modified
            HttpClientConfiguration defaultConfiguration = ctx.getBean(HttpClientConfiguration.class);
            assertEquals(Optional.of(Duration.ofSeconds(7)), defaultConfiguration.getReadTimeout());
            assertTrue(defaultConfiguration.isFollowRedirects());
            assertTrue(client.isRunning());

            // destroy the bean while the context, and the event loop the client shares, keep running
            ctx.destroyBean(ReactiveClientMetadataHttpClient.class);
            assertFalse(client.isRunning(), "The HTTP client must be closed when the bean is destroyed");
        }
    }

    @Test
    void blockingClientDelegatesToUserSuppliedReactiveClient() {
        Map<String, Object> config = Map.of("spec.name", "DefaultReactiveClientMetadataHttpClientTestReplacement");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertInstanceOf(StaticReactiveClientMetadataHttpClient.class, ctx.getBean(ReactiveClientMetadataHttpClient.class));
            assertSame(StaticReactiveClientMetadataHttpClient.METADATA,
                ctx.getBean(ClientMetadataHttpClient.class).clientMetadata("https://example.org/client-metadata"));
        }
    }

    @Requires(property = "spec.name", value = "DefaultReactiveClientMetadataHttpClientTestWiring")
    @Singleton
    static class CreatedClients implements BeanCreatedEventListener<HttpClient> {
        final List<HttpClient> clients = new CopyOnWriteArrayList<>();

        @Override
        public HttpClient onCreated(BeanCreatedEvent<HttpClient> event) {
            clients.add(event.getBean());
            return event.getBean();
        }
    }

    @Requires(property = "spec.name", value = "DefaultReactiveClientMetadataHttpClientTestReplacement")
    @Replaces(DefaultReactiveClientMetadataHttpClient.class)
    @Singleton
    static class StaticReactiveClientMetadataHttpClient implements ReactiveClientMetadataHttpClient {
        static final ClientMetadata METADATA = ClientMetadata.builder().clientId("https://example.org/client-metadata").build();

        @Override
        public Publisher<ClientMetadata> clientMetadata(String clientId) {
            return Mono.just(METADATA);
        }
    }
}
