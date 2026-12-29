package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.BeanContext;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpVersionSelection;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.http.HttpVersion;
import io.micronaut.json.JsonMapper;
import io.micronaut.json.tree.JsonNode;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.BeanCreatedEvent;
import io.micronaut.context.event.BeanCreatedEventListener;
import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.netty.DefaultHttpClient;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests of the client identifier validation, and tests of how the default clients are wired.
 */
class DefaultReactiveClientMetadataHttpClientTest {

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
            ReactiveClientMetadataHttpClient bean = assertInstanceOf(DefaultReactiveClientMetadataHttpClient.class, ctx.getBean(ReactiveClientMetadataHttpClient.class));
            assertEquals(before + 1, createdClients.clients.size());
            DefaultHttpClient client = assertInstanceOf(DefaultHttpClient.class, createdClients.clients.getLast());
            // a stricter setting of the default configuration is kept, a looser one is capped
            assertEquals(1024, client.getConfiguration().getMaxContentLength());
            assertEquals(Optional.of(Duration.ofSeconds(3)), client.getConfiguration().getReadTimeout());
            assertFalse(client.getConfiguration().isFollowRedirects());
            assertFalse(client.getConfiguration().getConnectionPoolConfiguration().isEnabled());
            // the shared default configuration is not modified
            HttpClientConfiguration defaultConfiguration = ctx.getBean(HttpClientConfiguration.class);
            assertTrue(defaultConfiguration.getConnectionPoolConfiguration().isEnabled());
            assertEquals(Optional.of(Duration.ofSeconds(7)), defaultConfiguration.getReadTimeout());
            assertTrue(defaultConfiguration.isFollowRedirects());
            assertTrue(client.isRunning());

            // destroy the bean while the context, and the event loop the client shares, keep running
            ctx.destroyBean(ReactiveClientMetadataHttpClient.class);
            assertFalse(client.isRunning(), "The HTTP client must be closed when the bean is destroyed");
            // never completes empty, not even without a client
            InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
                () -> Mono.from(bean.clientMetadata("https://example.org/client-metadata")).block());
            assertEquals(InvalidClientMetadataException.Reason.UNREACHABLE, e.getReason());
            assertEquals("The client metadata document cannot be fetched", e.getMessage());
            assertEquals(before + 1, createdClients.clients.size());
        }
    }

    @Test
    void usesTheGuardedResolverWhateverTheDefaultConfigurationUses() {
        HttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        defaultConfiguration.setAddressResolverGroupName("other");
        defaultConfiguration.setAlpnModes(List.of("h3"));
        defaultConfiguration.setExceptionOnErrorStatus(false);
        defaultConfiguration.setPlaintextMode(HttpVersionSelection.PlaintextMode.H2C);
        assertTrue(HttpVersionSelection.forClientConfiguration(defaultConfiguration).isHttp3());

        HttpClientConfiguration configuration = DefaultReactiveClientMetadataHttpClient.clientConfiguration(defaultConfiguration);

        assertEquals(UnguardedAddressResolverGroup.NAME, configuration.getAddressResolverGroupName());
        assertFalse(HttpVersionSelection.forClientConfiguration(configuration).isHttp3());
        assertEquals(List.of("http/1.1"), configuration.getAlpnModes());
        assertEquals(HttpVersionSelection.PlaintextMode.HTTP_1, configuration.getPlaintextMode());
        assertFalse(configuration.isDecompressionEnabled());
        assertTrue(configuration.isExceptionOnErrorStatus());
        // the default configuration is not modified
        assertEquals("other", defaultConfiguration.getAddressResolverGroupName());
        assertEquals(List.of("h3"), defaultConfiguration.getAlpnModes());
        assertTrue(defaultConfiguration.isDecompressionEnabled());
    }

    @Test
    void failsClosedWithAnHttpClientWhichDoesNotUseTheResolver() {
        BeanContext beanContext = mock(BeanContext.class);
        HttpClient client = mock(HttpClient.class);
        when(beanContext.createBean(eq(HttpClient.class), any(LoadBalancer.class), any(HttpClientConfiguration.class))).thenReturn(client);

        assertThrows(ConfigurationException.class, () -> new DefaultReactiveClientMetadataHttpClient(beanContext,
            new DefaultHttpClientConfiguration(), ClientMetadataHttpClientConfigurationPropertiesTest.configuration(false, false, false), mock(JsonMapper.class), new DefaultClientMetadataSsl(), ClientMetadataConnectionGuardTest.guard()));
        verify(client).close();
        verify(client, never()).exchange(any(HttpRequest.class), eq(byte[].class));
    }

    @Test
    void failsClosedWithANettyClientWhichHasAnotherConfiguration() {
        BeanContext beanContext = mock(BeanContext.class);
        DefaultHttpClient client = DefaultHttpClient.builder().build();
        when(beanContext.createBean(eq(HttpClient.class), any(LoadBalancer.class), any(HttpClientConfiguration.class))).thenReturn(client);

        assertThrows(ConfigurationException.class, () -> new DefaultReactiveClientMetadataHttpClient(beanContext,
            new DefaultHttpClientConfiguration(), ClientMetadataHttpClientConfigurationPropertiesTest.configuration(false, false, false), mock(JsonMapper.class), new DefaultClientMetadataSsl(), ClientMetadataConnectionGuardTest.guard()));
        assertFalse(client.isRunning());
    }

    /**
     * The overall deadline does not depend on the timeouts of the HTTP client.
     */
    @Test
    void theDeadlineDoesNotDependOnTheHttpClient() {
        HttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        defaultConfiguration.setRequestTimeout(Duration.ofMillis(100));
        BeanContext beanContext = mock(BeanContext.class);
        when(beanContext.createBean(eq(HttpClient.class), any(LoadBalancer.class), any(HttpClientConfiguration.class))).thenAnswer(invocation -> {
            DefaultHttpClient client = mock(DefaultHttpClient.class);
            when(client.getConfiguration()).thenReturn(invocation.getArgument(2));
            when(client.exchange(any(HttpRequest.class), eq(byte[].class))).thenReturn(Mono.never());
            return client;
        });
        ReactiveClientMetadataHttpClient client = new DefaultReactiveClientMetadataHttpClient(beanContext,
            defaultConfiguration, ClientMetadataHttpClientConfigurationPropertiesTest.configuration(false, false, false), mock(JsonMapper.class), new DefaultClientMetadataSsl(), ClientMetadataConnectionGuardTest.guard());

        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata("https://example.org/client-metadata")).block(Duration.ofSeconds(10)));
        assertEquals(InvalidClientMetadataException.Reason.UNREACHABLE, e.getReason());
    }

    /**
     * The document is checked before it is read as metadata, so that a failure to read it does not hide why it is rejected.
     */
    @Test
    void checksTheDocumentBeforeReadingTheMetadata() throws IOException {
        JsonMapper jsonMapper = JsonMapper.createDefault();
        String clientId = "https://example.org/client-metadata";
        JsonNode clean = jsonMapper.readValue("{\"client_id\":\"" + clientId + "\"}", JsonNode.class);
        JsonNode secret = jsonMapper.readValue("{\"client_id\":\"" + clientId + "\",\"client_secret#fr\":\"fixture\"}", JsonNode.class);
        JsonNode privateKey = jsonMapper.readValue("{\"client_id\":\"" + clientId + "\",\"jwks\":{\"keys\":[{\"kty\":\"EC\",\"d\":\"x\"}]}}", JsonNode.class);
        JsonNode other = jsonMapper.readValue("{\"client_id\":\"https://example.org/other\"}", JsonNode.class);
        JsonNode missing = jsonMapper.readValue("{\"client_id\":null}", JsonNode.class);
        IOException unreadable = new IOException("fixture");
        assertEquals(InvalidClientMetadataException.Reason.SHARED_SECRET, reason(clientId, secret, null, unreadable));
        assertEquals(InvalidClientMetadataException.Reason.PRIVATE_KEY, reason(clientId, privateKey, null, unreadable));
        assertEquals(InvalidClientMetadataException.Reason.CLIENT_ID_MISMATCH, reason(clientId, other, null, unreadable));
        assertEquals(InvalidClientMetadataException.Reason.MISSING_CLIENT_ID, reason(clientId, missing, null, unreadable));
        assertEquals(InvalidClientMetadataException.Reason.UNREADABLE_DOCUMENT, reason(clientId, clean, null, unreadable));
        assertEquals(InvalidClientMetadataException.Reason.UNREADABLE_DOCUMENT, reason(clientId, clean, null, new IllegalStateException("fixture")));
        assertEquals(InvalidClientMetadataException.Reason.UNREADABLE_DOCUMENT, reason(clientId, clean, null, null));
    }

    /**
     * A reader which takes another one of the values of a repeated client_id for the document than for the metadata.
     */
    @Test
    void checksTheClientIdOfTheMetadata() throws IOException {
        JsonMapper jsonMapper = JsonMapper.createDefault();
        String clientId = "https://example.org/client-metadata";
        JsonNode clean = jsonMapper.readValue("{\"client_id\":\"" + clientId + "\"}", JsonNode.class);
        InvalidClientMetadataException mismatch = assertThrows(InvalidClientMetadataException.class,
            () -> SharedSecretsTest.fetch(clientId, clean, ClientMetadata.builder().clientId("https://example.org/other").build()));
        assertEquals(InvalidClientMetadataException.Reason.CLIENT_ID_MISMATCH, mismatch.getReason());
        assertEquals("https://example.org/other", mismatch.getDocumentClientId());
        assertEquals(InvalidClientMetadataException.Reason.MISSING_CLIENT_ID, assertThrows(InvalidClientMetadataException.class,
            () -> SharedSecretsTest.fetch(clientId, clean, ClientMetadata.builder().build())).getReason());
    }

    private static InvalidClientMetadataException.Reason reason(String clientId, JsonNode json, @Nullable ClientMetadata metadata, @Nullable Exception error) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class, () -> SharedSecretsTest.fetch(clientId, json, metadata, error));
        assertNull(e.getCause());
        return e.getReason();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void failsClosedWithAProxy(boolean selector) {
        HttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        if (selector) {
            defaultConfiguration.setProxySelector(ProxySelector.of(new InetSocketAddress("localhost", 3128)));
        } else {
            defaultConfiguration.setProxyAddress(new InetSocketAddress("localhost", 3128));
        }
        BeanContext beanContext = mock(BeanContext.class);
        ConfigurationException e = assertThrows(ConfigurationException.class, () -> new DefaultReactiveClientMetadataHttpClient(beanContext,
            defaultConfiguration, ClientMetadataHttpClientConfigurationPropertiesTest.configuration(false, false, false), mock(JsonMapper.class), new DefaultClientMetadataSsl(), ClientMetadataConnectionGuardTest.guard()));
        assertTrue(e.getMessage().contains("proxy"));
        verifyNoInteractions(beanContext);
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


    /**
     * The deprecated HTTP version takes precedence over the ALPN and plaintext modes in Micronaut Core.
     */
    @ParameterizedTest
    @ValueSource(strings = {"HTTP_2_0", "HTTP_1_1", "HTTP_1_0"})
    @SuppressWarnings("deprecation")
    void usesOnlyHttp1WhateverTheHttpVersionOfTheDefaultConfiguration(String version) {
        HttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        defaultConfiguration.setHttpVersion(HttpVersion.valueOf(version));
        defaultConfiguration.setAlpnModes(List.of("h2", "http/1.1"));
        defaultConfiguration.setPlaintextMode(HttpVersionSelection.PlaintextMode.H2C);
        HttpClientConfiguration configuration = DefaultReactiveClientMetadataHttpClient.clientConfiguration(defaultConfiguration);
        assertEquals(HttpVersion.HTTP_1_1, configuration.getHttpVersion());
        assertTrue(DefaultReactiveClientMetadataHttpClient.usesOnlyHttp1(configuration));
        assertEquals(HttpVersion.valueOf(version), defaultConfiguration.getHttpVersion());
    }

    @Test
    @SuppressWarnings("deprecation")
    void findsWhetherAConfigurationUsesOnlyHttp1() {
        HttpClientConfiguration configuration = new DefaultHttpClientConfiguration();
        configuration.setPlaintextMode(HttpVersionSelection.PlaintextMode.HTTP_1);
        configuration.setAlpnModes(List.of("http/1.1"));
        assertTrue(DefaultReactiveClientMetadataHttpClient.usesOnlyHttp1(configuration));
        configuration.setAlpnModes(List.of("h2", "http/1.1"));
        assertFalse(DefaultReactiveClientMetadataHttpClient.usesOnlyHttp1(configuration));
        configuration.setAlpnModes(List.of("h3"));
        assertFalse(DefaultReactiveClientMetadataHttpClient.usesOnlyHttp1(configuration));
        configuration.setAlpnModes(List.of("http/1.1"));
        configuration.setPlaintextMode(HttpVersionSelection.PlaintextMode.H2C);
        assertFalse(DefaultReactiveClientMetadataHttpClient.usesOnlyHttp1(configuration));
        configuration.setPlaintextMode(HttpVersionSelection.PlaintextMode.H2C_PRIOR_KNOWLEDGE);
        assertFalse(DefaultReactiveClientMetadataHttpClient.usesOnlyHttp1(configuration));
        configuration.setHttpVersion(HttpVersion.HTTP_1_1);
        assertTrue(DefaultReactiveClientMetadataHttpClient.usesOnlyHttp1(configuration));
        configuration.setHttpVersion(HttpVersion.HTTP_1_0);
        assertTrue(DefaultReactiveClientMetadataHttpClient.usesOnlyHttp1(configuration));
        configuration.setHttpVersion(HttpVersion.HTTP_2_0);
        assertFalse(DefaultReactiveClientMetadataHttpClient.usesOnlyHttp1(configuration));
    }

    /**
     * Micronaut Core does not let a configuration go back to no HTTP version, so the configuration is not a copy.
     */
    @Test
    void failsClosedWithAConfigurationWhichDoesNotUseOnlyHttp1() {
        HttpClientConfiguration configuration = new DefaultHttpClientConfiguration();
        configuration.setAlpnModes(List.of("h3"));
        BeanContext beanContext = mock(BeanContext.class);
        ConfigurationException e = assertThrows(ConfigurationException.class,
            () -> DefaultReactiveClientMetadataHttpClient.createGuardedClient(beanContext, configuration));
        assertEquals("Client metadata documents can only be fetched with HTTP/1.1", e.getMessage());
        verifyNoInteractions(beanContext);
    }
}
