package io.micronaut.security.endpoints.metadata;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.context.BeanProvider;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.server.util.HttpHostResolver;
import io.micronaut.security.endpoints.OauthController;
import io.micronaut.security.endpoints.OauthControllerConfiguration;
import io.micronaut.security.endpoints.introspection.IntrospectionConfiguration;
import io.micronaut.security.endpoints.introspection.IntrospectionController;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests of {@link DefaultAuthorizationServerMetadataProvider} which do not depend on the order in which the bean context injects
 * the customizers.
 */
class DefaultAuthorizationServerMetadataProviderTest {

    private final Logger logger = (Logger) LoggerFactory.getLogger(DefaultAuthorizationServerMetadataProvider.class);
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private Level previousLevel;

    @BeforeEach
    void attachAppender() {
        previousLevel = logger.getLevel();
        logger.setLevel(Level.WARN);
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void detachAppender() {
        logger.detachAppender(appender);
        logger.setLevel(previousLevel);
    }

    @Test
    void customizersAreSortedByOrderWhateverTheInjectionOrder() {
        AuthorizationServerMetadataCustomizer<HttpRequest<?>> first = new AppendingCustomizer("first", -10);
        AuthorizationServerMetadataCustomizer<HttpRequest<?>> second = new AppendingCustomizer("second", 10);
        AuthorizationServerMetadataConfigurationProperties configuration = configuration("https://as.example.com");
        DefaultAuthorizationServerMetadataProvider provider = provider(configuration, new ArrayList<>(List.of(second, first)));
        AuthorizationServerMetadata metadata = provider.get(null, HttpRequest.GET("/"));
        assertEquals("first,second", metadata.getAdditionalClaims().get("applied"));
    }

    @Test
    void invalidEndpointValueIsWarnedOnceNamingTheProperty() {
        AuthorizationServerMetadataConfigurationProperties configuration = configuration("https://as.example.com");
        configuration.setAuthorizationEndpoint("as.example.com/authorize");
        DefaultAuthorizationServerMetadataProvider provider = provider(configuration, List.of());
        for (int i = 0; i < 3; i++) {
            assertNull(provider.get(null, HttpRequest.GET("/")).getAuthorizationEndpoint());
        }
        assertEquals(1, appender.list.size());
        String message = appender.list.get(0).getFormattedMessage();
        assertTrue(message.contains(AuthorizationServerMetadataConfiguration.PREFIX + ".authorization-endpoint [as.example.com/authorize]"), message);
    }

    @Test
    void invalidConfiguredIssuerIsWarnedOnceNamingTheProperty() {
        DefaultAuthorizationServerMetadataProvider provider = provider(configuration("as.example.com/tenant1"), List.of());
        for (int i = 0; i < 3; i++) {
            assertNull(provider.get(null, HttpRequest.GET("/")));
            assertNull(provider.get("/tenant1", HttpRequest.GET("/")));
        }
        assertEquals(1, appender.list.size());
        String message = appender.list.get(0).getFormattedMessage();
        assertTrue(message.contains(AuthorizationServerMetadataConfiguration.PREFIX + ".issuer [as.example.com/tenant1]"), message);
    }

    @Test
    void invalidDerivedIssuerIsNotWarned() {
        HttpHostResolver hostResolver = request -> "http://a b";
        DefaultAuthorizationServerMetadataProvider provider = provider(configuration(null), List.of(), hostResolver);
        assertNull(provider.get(null, HttpRequest.GET("/")));
        assertTrue(appender.list.isEmpty());
    }

    @Test
    void manyTrailingSlashesAreMatchedInLinearTime() {
        DefaultAuthorizationServerMetadataProvider provider = provider(configuration("https://as.example.com/tenant1"), List.of());
        String slashes = "/".repeat(200_000);
        long start = System.nanoTime();
        assertNotNull(provider.get("/tenant1" + slashes, HttpRequest.GET("/")));
        assertNull(provider.get(slashes, HttpRequest.GET("/")));
        assertNull(provider.get("/tenant2" + slashes, HttpRequest.GET("/")));
        // The quadratic trim took seconds for this input; the linear comparison takes well under a millisecond.
        assertTrue(System.nanoTime() - start < 1_000_000_000L);
    }

    @Test
    void invalidValueIsWarnedAgainAfterItChanges() {
        AuthorizationServerMetadataConfigurationProperties configuration = configuration("https://as.example.com");
        DefaultAuthorizationServerMetadataProvider provider = provider(configuration, List.of());
        configuration.setTokenEndpoint("as.example.com/token");
        provider.get(null, HttpRequest.GET("/"));
        provider.get(null, HttpRequest.GET("/"));
        configuration.setTokenEndpoint("/token");
        assertEquals("https://as.example.com/token", provider.get(null, HttpRequest.GET("/")).getTokenEndpoint());
        configuration.setTokenEndpoint("as.example.com/token");
        provider.get(null, HttpRequest.GET("/"));
        assertEquals(2, appender.list.size());
    }

    @Test
    void invalidIssuerIsWarnedAgainAfterItChanges() {
        AuthorizationServerMetadataConfigurationProperties configuration = configuration("as.example.com");
        DefaultAuthorizationServerMetadataProvider provider = provider(configuration, List.of());
        assertNull(provider.get(null, HttpRequest.GET("/")));
        configuration.setIssuer("https://as.example.com");
        assertNotNull(provider.get(null, HttpRequest.GET("/")));
        configuration.setIssuer("as.example.com");
        assertNull(provider.get(null, HttpRequest.GET("/")));
        assertNull(provider.get(null, HttpRequest.GET("/")));
        assertEquals(2, appender.list.size());
    }

    @Test
    void contextPathChangeIsApplied() {
        AuthorizationServerMetadataConfigurationProperties configuration = configuration("https://as.example.com");
        configuration.setTokenEndpoint("/token");
        String[] contextPath = {null};
        BeanProvider absent = absent();
        @SuppressWarnings("unchecked")
        DefaultAuthorizationServerMetadataProvider provider = new DefaultAuthorizationServerMetadataProvider(configuration,
            request -> "http://localhost", () -> contextPath[0], absent, absent, absent, absent, List.of());
        assertEquals("https://as.example.com/token", provider.get(null, HttpRequest.GET("/")).getTokenEndpoint());
        contextPath[0] = "/ctx";
        assertEquals("https://as.example.com/ctx/token", provider.get(null, HttpRequest.GET("/")).getTokenEndpoint());
    }

    @Test
    void derivedPathsGetALeadingSlashAndInvalidOnesAreOmitted() {
        OauthControllerConfiguration oauthConfiguration = mock(OauthControllerConfiguration.class);
        when(oauthConfiguration.getPath()).thenReturn("oauth/token");
        IntrospectionConfiguration introspectionConfiguration = mock(IntrospectionConfiguration.class);
        when(introspectionConfiguration.getPath()).thenReturn("/a b");
        DefaultAuthorizationServerMetadataProvider provider = new DefaultAuthorizationServerMetadataProvider(configuration("https://as.example.com"),
            request -> "http://localhost", () -> "/", present(mock(OauthController.class)), present(oauthConfiguration),
            present(mock(IntrospectionController.class)), present(introspectionConfiguration), List.of());
        AuthorizationServerMetadata metadata = provider.get(null, HttpRequest.GET("/"));
        assertEquals("https://as.example.com/oauth/token", metadata.getTokenEndpoint());
        assertNull(metadata.getIntrospectionEndpoint());
        assertEquals(1, appender.list.size());
        assertTrue(appender.list.get(0).getFormattedMessage().contains("[/a b]"));
    }

    @SuppressWarnings("unchecked")
    private static <T> BeanProvider<T> present(T bean) {
        BeanProvider<T> provider = mock(BeanProvider.class);
        when(provider.isPresent()).thenReturn(true);
        when(provider.get()).thenReturn(bean);
        return provider;
    }

    @SuppressWarnings("rawtypes")
    private static BeanProvider absent() {
        BeanProvider absent = mock(BeanProvider.class);
        when(absent.isPresent()).thenReturn(false);
        return absent;
    }

    private static AuthorizationServerMetadataConfigurationProperties configuration(String issuer) {
        AuthorizationServerMetadataConfigurationProperties configuration = new AuthorizationServerMetadataConfigurationProperties();
        configuration.setEnabled(true);
        configuration.setIssuer(issuer);
        return configuration;
    }

    private static DefaultAuthorizationServerMetadataProvider provider(AuthorizationServerMetadataConfiguration configuration,
                                                                       List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> customizers) {
        return provider(configuration, customizers, request -> "http://localhost");
    }

    @SuppressWarnings("unchecked")
    private static DefaultAuthorizationServerMetadataProvider provider(AuthorizationServerMetadataConfiguration configuration,
                                                                       List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> customizers,
                                                                       HttpHostResolver hostResolver) {
        BeanProvider absent = mock(BeanProvider.class);
        when(absent.isPresent()).thenReturn(false);
        return new DefaultAuthorizationServerMetadataProvider(configuration, hostResolver, () -> "/",
            absent, absent, absent, absent, customizers);
    }

    private record AppendingCustomizer(String name, int order) implements AuthorizationServerMetadataCustomizer<HttpRequest<?>> {
        @Override
        public void customize(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull HttpRequest<?> request) {
            Object applied = builder.getAdditionalClaims().get("applied");
            builder.additionalClaim("applied", applied == null ? name : applied + "," + name);
        }

        @Override
        public int getOrder() {
            return order;
        }
    }
}
