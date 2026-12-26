package io.micronaut.security.oauth2.endpoint.token.request;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.BeanContext;
import io.micronaut.context.BeanProvider;
import io.micronaut.context.annotation.Bean;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.BeanCreatedEvent;
import io.micronaut.context.event.BeanCreatedEventListener;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.endpoint.token.request.context.ClientCredentialsTokenRequestContext;
import io.micronaut.security.oauth2.endpoint.token.request.context.TokenRequestContext;
import io.micronaut.security.oauth2.endpoint.token.response.TokenResponse;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.reactivestreams.Publisher;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.net.MalformedURLException;
import java.net.URL;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OauthClientEndpointUrlsStartupCheckTest {

    private static final String SPEC_NAME = "OauthClientEndpointUrlsStartupCheckTest";
    private static final String PREFIX = "micronaut.security.oauth2.clients.acme.";

    private final Logger logger = (Logger) LoggerFactory.getLogger(OauthClientEndpointUrlsStartupCheck.class);
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();

    @BeforeEach
    void attachAppender() {
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void detachAppender() {
        logger.detachAppender(appender);
        appender.stop();
        logger.setLevel(null);
    }

    @Test
    void tokenUrlWithoutSchemeIsReportedOnce() {
        try (ApplicationContext ctx = ApplicationContext.run(config(Map.of("token.url", "idp.example.com/oauth/token")))) {
            assertTrue(ctx.isRunning());
            assertEquals(List.of("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.token.url is set to [idp.example.com/oauth/token], "
                + "which is not an absolute http or https URL. Token requests will fail. Set a URL which starts with https:// (or http://), "
                + "for example [https://idp.example.com/oauth/token]."), warnings());
            HttpClientCreations creations = ctx.getBean(HttpClientCreations.class);
            assertEquals(0, creations.count.get(), "the check must not create an HTTP client");

            // control: the listener sees the client the first token request creates
            OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName("acme"));
            TokenEndpointClient tokenEndpointClient = ctx.getBean(TokenEndpointClient.class);
            ClientCredentialsTokenRequestContext context = new ClientCredentialsTokenRequestContext("read", clientConfiguration.getTokenEndpoint(), clientConfiguration);
            assertThrows(ConfigurationException.class, () -> Mono.from(tokenEndpointClient.sendRequest(context)).block());
            assertEquals(1, creations.count.get());
        }
    }

    @Test
    void absoluteUrlsAreNotReported() {
        try (ApplicationContext ctx = ApplicationContext.run(config(Map.of(
            "token.url", "https://idp.example.com/oauth/token",
            "authorization.url", "HTTP://idp.example.com/oauth/authorize")))) {
            assertTrue(ctx.containsBean(OauthClientEndpointUrlsStartupCheck.class));
            assertEquals(List.of(), warnings());
        }
    }

    @Test
    void relativeUrlWithNamedServiceIsNotReported() {
        Map<String, Object> config = config(Map.of("token.url", "/oauth/token"));
        config.put("micronaut.http.services.acme.url", "https://idp.example.com");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertTrue(ctx.containsBean(OauthClientEndpointUrlsStartupCheck.class));
            assertEquals(List.of(), warnings());
            assertEquals(0, ctx.getBean(HttpClientCreations.class).count.get(), "the check must not create an HTTP client");
        }
    }

    @Test
    void hostAndPortWithNamedServiceIsReported() {
        Map<String, Object> config = config(Map.of("token.url", "localhost:8080/token"));
        config.put("micronaut.http.services.acme.url", "https://idp.example.com");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            // configuring the service does not help: the value is read as a url with the scheme localhost
            assertEquals(List.of("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.token.url is set to [localhost:8080/token], "
                + "which is not an absolute http or https URL. Token requests will fail. "
                + "It is read as a URL with the scheme [localhost], not as a host name. "
                + "Set a URL which starts with https:// (or http://), for example [https://localhost:8080/token]."), warnings());
        }
    }

    @Test
    void disabledClientIsNotReported() {
        Map<String, Object> config = config(Map.of("token.url", "idp.example.com/oauth/token"));
        config.put(PREFIX + "enabled", false);
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertTrue(ctx.containsBean(OauthClientEndpointUrlsStartupCheck.class));
            assertEquals(List.of(), warnings());
        }
    }

    @Test
    void clientWithoutTokenConfigurationIsNotReported() {
        try (ApplicationContext ctx = ApplicationContext.run(config(Map.of("client-credentials.enabled", true)))) {
            assertTrue(ctx.containsBean(OauthClientEndpointUrlsStartupCheck.class));
            assertEquals(List.of(), warnings());
        }
    }

    @Test
    void eachOffendingPropertyIsReported() {
        Map<String, Object> config = config(Map.of(
            "token.url", "idp.example.com/oauth/token",
            "authorization.url", "idp.example.com/oauth/authorize",
            "openid.token.url", "localhost:8080/token",
            "openid.authorization.url", "/authorize"));
        config.put("micronaut.security.oauth2.clients.acme.openid.fetch-configuration", false);
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertTrue(ctx.isRunning());
            List<String> warnings = warnings();
            assertEquals(4, warnings.size(), warnings.toString());
            assertTrue(warnings.contains("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.authorization.url is set to [idp.example.com/oauth/authorize], "
                + "which is not an absolute http or https URL. The login redirect will not reach the provider: "
                + "the browser resolves a URL without a scheme against this application. "
                + "Set a URL which starts with https:// (or http://), for example [https://idp.example.com/oauth/authorize]."), warnings.toString());
            assertTrue(warnings.stream().anyMatch(w -> w.startsWith("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.openid.authorization.url is set to [/authorize], ")), warnings.toString());
            assertTrue(warnings.stream().anyMatch(w -> w.startsWith("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.openid.token.url is set to [localhost:8080/token], ")), warnings.toString());
            assertTrue(warnings.stream().anyMatch(w -> w.startsWith("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.token.url is set to [idp.example.com/oauth/token], ")), warnings.toString());
        }
    }

    @Test
    void camelCaseClientNameIsShownAsTheKeyWhichBinds() {
        Map<String, Object> config = new HashMap<>();
        config.put("spec.name", SPEC_NAME);
        config.put("micronaut.security.oauth2.clients.myProvider.client-id", "client-id-fixture");
        config.put("micronaut.security.oauth2.clients.myProvider.token.url", "/oauth/token");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertEquals(1, warnings().size(), warnings().toString());
            assertTrue(warnings().get(0).startsWith("OAuth 2.0 client [my-provider]: micronaut.security.oauth2.clients.my-provider.token.url is set to"), warnings().get(0));
            assertTrue(warnings().get(0).contains("configure micronaut.http.services.my-provider.url if"), warnings().get(0));
        }
        // the hyphenated service key is the one which applies to that client
        config.put("micronaut.http.services.my-provider.url", "https://idp.example.com");
        appender.list.clear();
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertEquals(List.of(), warnings());
        }
    }

    /**
     * The check runs once the context has started, so the logger level set in configuration applies to it.
     */
    @Test
    void loggerLevelFromConfigurationApplies() {
        Map<String, Object> config = config(Map.of(
            "token.url", "idp.example.com/oauth/token",
            "authorization.url", "idp.example.com/oauth/authorize",
            "openid.token.url", "localhost:8080/token",
            "openid.authorization.url", "/authorize"));
        config.put("micronaut.security.oauth2.clients.acme.openid.fetch-configuration", false);
        config.put("logger.levels." + OauthClientEndpointUrlsStartupCheck.class.getName(), "ERROR");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertEquals(Level.ERROR, logger.getLevel());
            assertEquals(List.of(), warnings());
        }
    }

    /**
     * A token endpoint client built with a caller-supplied HTTP client resolves a relative url against that client's base url.
     */
    @Test
    void relativeTokenUrlWithCallerSuppliedClientIsNotReported() {
        Map<String, Object> config = config(Map.of("token.url", "/oauth/token"));
        config.put("spec.name", SPEC_NAME + "CallerSupplied");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertInstanceOf(DefaultTokenEndpointClient.class, ctx.getBean(TokenEndpointClient.class));
            assertFalse(ctx.getBean(DefaultTokenEndpointClient.class).resolvesRelativeUrlsAgainstNamedServices());
            assertEquals(List.of(), warnings());
        }
    }

    /**
     * Relative urls of a client are not reported when a service is named after the client, authorization urls included.
     */
    @Test
    void relativeAuthorizationUrlWithNamedServiceIsNotReported() {
        Map<String, Object> config = config(Map.of(
            "token.url", "https://idp.example.com/oauth/token",
            "authorization.url", "idp.example.com/oauth/authorize"));
        config.put("micronaut.http.services.acme.read-timeout", "5s");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertEquals(List.of(), warnings());
        }
    }

    @Test
    void relativePathAdvisesTheNamedService() {
        try (ApplicationContext ctx = ApplicationContext.run(config(Map.of("token.url", "/oauth/token")))) {
            assertEquals(List.of("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.token.url is set to [/oauth/token], "
                + "which is not an absolute http or https URL. Token requests will fail. Set a URL which starts with https:// (or http://), "
                + "or configure micronaut.http.services.acme.url if the value is meant as a relative path."), warnings());
        }
    }

    @Test
    void otherSchemeAndMissingHostAreExplained() {
        try (ApplicationContext ctx = ApplicationContext.run(config(Map.of(
            "token.url", "htps://idp.example.com/oauth/token",
            "authorization.url", "https:///oauth/authorize")))) {
            List<String> warnings = warnings();
            assertTrue(warnings.contains("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.token.url is set to [htps://idp.example.com/oauth/token], "
                + "which is not an absolute http or https URL. Token requests will fail. "
                + "The scheme [htps] is not http or https. Set a URL which starts with https:// (or http://)."), warnings.toString());
            assertTrue(warnings.contains("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.authorization.url is set to [https:///oauth/authorize], "
                + "which is not an absolute http or https URL. The login redirect will not reach the provider. Put the host name after https://."), warnings.toString());
        }
    }

    /**
     * Decision 5: an HttpClient bean named after the client silences the report of a url without a scheme.
     */
    @Test
    void namedHttpClientBeanIsNotReported() {
        Map<String, Object> config = config(Map.of("token.url", "idp.example.com/oauth/token", "authorization.url", "/oauth/authorize"));
        config.put("spec.name", SPEC_NAME + "NamedClient");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertTrue(ctx.containsBean(HttpClient.class, Qualifiers.byName("acme")));
            assertTrue(ctx.containsBean(OauthClientEndpointUrlsStartupCheck.class));
            assertEquals(List.of(), warnings());
        }
    }

    /**
     * Decision 5: an HttpClientConfiguration bean named after the client, other than micronaut.http.services, silences it too.
     */
    @Test
    void namedHttpClientConfigurationBeanIsNotReported() {
        Map<String, Object> config = config(Map.of("token.url", "idp.example.com/oauth/token"));
        config.put("spec.name", SPEC_NAME + "NamedConfiguration");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertInstanceOf(DefaultHttpClientConfiguration.class, ctx.getBean(HttpClientConfiguration.class, Qualifiers.byName("acme")));
            assertEquals(List.of(), warnings());
        }
    }

    @Test
    void hostlessHttpsUrlWithCredentialsIsReportedWithoutThem() {
        try (ApplicationContext ctx = ApplicationContext.run(config(Map.of("token.url", "https://user:pw-fixture-not-a-secret@/oauth/token")))) {
            assertEquals(List.of("OAuth 2.0 client [acme]: micronaut.security.oauth2.clients.acme.token.url is set to [https://***@/oauth/token], "
                + "which is not an absolute http or https URL. Token requests will fail. Put the host name after https://."), warnings());
        }
    }

    @Test
    void underscoreHostIsNotReported() {
        try (ApplicationContext ctx = ApplicationContext.run(config(Map.of("token.url", "http://keycloak_1:8080/oauth/token")))) {
            assertEquals(List.of(), warnings());
        }
    }

    @Test
    void checkIsAbsentWhenTheTokenEndpointClientIsReplaced() {
        Map<String, Object> config = config(Map.of("token.url", "idp.example.com/oauth/token"));
        config.put("spec.name", SPEC_NAME + "Replaced");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertTrue(ctx.isRunning());
            assertInstanceOf(CustomTokenEndpointClient.class, ctx.getBean(TokenEndpointClient.class));
            assertEquals(List.of(), warnings());
        }
    }

    @Test
    void programmaticClientConfigurationAndFailingConfigurationDoNotBreakTheCheck() {
        OauthClientConfiguration failing = Mockito.mock(OauthClientConfiguration.class);
        Mockito.when(failing.isEnabled()).thenReturn(true);
        OauthClientConfiguration failingToggle = Mockito.mock(OauthClientConfiguration.class);
        Mockito.when(failingToggle.isEnabled()).thenThrow(new IllegalStateException("broken toggle"));
        Mockito.when(failing.getName()).thenThrow(new IllegalStateException("broken"));
        OauthClientConfiguration built = OauthClientConfiguration.builder()
            .name("built")
            .clientId("client-id-fixture")
            .token("idp.example.com/oauth/token")
            .authorization("/oauth/authorize")
            .build();
        BeanContext beanContext = Mockito.mock(BeanContext.class);
        DefaultTokenEndpointClient tokenEndpointClient = new DefaultTokenEndpointClient(beanContext, new DefaultHttpClientConfiguration());
        new OauthClientEndpointUrlsStartupCheck(List.of(failingToggle, failing, built), () -> tokenEndpointClient, beanContext).onApplicationEvent(null);
        assertEquals(List.of(
            "OAuth 2.0 client [built]: the token.url of the client configuration created in code is set to [idp.example.com/oauth/token], "
                + "which is not an absolute http or https URL. Token requests will fail. Set a URL which starts with https:// (or http://), "
                + "for example [https://idp.example.com/oauth/token].",
            "OAuth 2.0 client [built]: the authorization.url of the client configuration created in code is set to [/oauth/authorize], "
                + "which is not an absolute http or https URL. The login redirect will not reach the provider: "
                + "the browser resolves a URL without a scheme against this application. "
                + "Set a URL which starts with https:// (or http://)."), warnings());
    }

    /**
     * Without an enabled client there is nothing to check, so the token endpoint client is not created at startup.
     */
    @Test
    void tokenEndpointClientIsNotResolvedWithoutAnEnabledClient() {
        OauthClientConfiguration disabled = OauthClientConfiguration.builder()
            .name("disabled")
            .clientId("client-id-fixture")
            .token("idp.example.com/oauth/token")
            .enabled(false)
            .build();
        AtomicInteger resolutions = new AtomicInteger();
        BeanProvider<TokenEndpointClient> provider = () -> {
            resolutions.incrementAndGet();
            throw new IllegalStateException("must not be resolved");
        };
        new OauthClientEndpointUrlsStartupCheck(List.of(), provider, Mockito.mock(BeanContext.class)).onApplicationEvent(null);
        new OauthClientEndpointUrlsStartupCheck(List.of(disabled), provider, Mockito.mock(BeanContext.class)).onApplicationEvent(null);
        assertEquals(0, resolutions.get());
        assertEquals(List.of(), warnings());
    }

    @Test
    void unresolvableTokenEndpointClientDoesNotBreakTheCheck() {
        OauthClientConfiguration built = OauthClientConfiguration.builder()
            .name("built")
            .clientId("client-id-fixture")
            .token("idp.example.com/oauth/token")
            .build();
        new OauthClientEndpointUrlsStartupCheck(List.of(built), () -> {
            throw new IllegalStateException("several token endpoint clients");
        }, Mockito.mock(BeanContext.class)).onApplicationEvent(null);
        assertEquals(List.of(), warnings());
    }

    private List<String> warnings() {
        return appender.list.stream()
            .filter(e -> e.getLevel() == Level.WARN)
            .map(ILoggingEvent::getFormattedMessage)
            .toList();
    }

    private static Map<String, Object> config(Map<String, Object> clientProperties) {
        Map<String, Object> config = new HashMap<>();
        config.put("spec.name", SPEC_NAME);
        config.put(PREFIX + "client-id", "client-id-fixture");
        config.put(PREFIX + "client-secret", "client-secret-fixture-not-a-secret");
        clientProperties.forEach((key, value) -> config.put(PREFIX + key, value));
        return config;
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class HttpClientCreations implements BeanCreatedEventListener<HttpClient> {
        final AtomicInteger count = new AtomicInteger();

        @Override
        public HttpClient onCreated(BeanCreatedEvent<HttpClient> event) {
            count.incrementAndGet();
            return event.getBean();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME + "NamedClient")
    @Factory
    static class NamedClientFactory {
        @Bean(preDestroy = "close")
        @Singleton
        @Named("acme")
        HttpClient acmeClient(BeanContext beanContext) {
            return beanContext.createBean(HttpClient.class, LoadBalancer.empty(), new DefaultHttpClientConfiguration());
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME + "NamedConfiguration")
    @Factory
    static class NamedConfigurationFactory {
        @Singleton
        @Named("acme")
        DefaultHttpClientConfiguration acmeConfiguration() {
            return new DefaultHttpClientConfiguration();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME + "CallerSupplied")
    @Factory
    static class CallerSuppliedClientFactory {
        @Bean(preDestroy = "close")
        @Singleton
        @Named("caller-supplied")
        HttpClient callerSuppliedClient() throws MalformedURLException {
            return HttpClient.create(new URL("https://idp.example.com"));
        }

        @Singleton
        @Replaces(DefaultTokenEndpointClient.class)
        DefaultTokenEndpointClient tokenEndpointClient(@Named("caller-supplied") HttpClient httpClient) {
            return new DefaultTokenEndpointClient(httpClient);
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME + "Replaced")
    @Replaces(DefaultTokenEndpointClient.class)
    @Singleton
    static class CustomTokenEndpointClient implements TokenEndpointClient {
        @Override
        public <G, R extends TokenResponse> Publisher<R> sendRequest(TokenRequestContext<G, R> requestContext) {
            return Mono.empty();
        }
    }
}
