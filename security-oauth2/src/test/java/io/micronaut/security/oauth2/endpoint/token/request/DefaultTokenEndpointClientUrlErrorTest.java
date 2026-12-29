package io.micronaut.security.oauth2.endpoint.token.request;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Bean;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.io.socket.SocketUtils;
import io.micronaut.discovery.exceptions.NoAvailableServiceException;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.http.client.exceptions.HttpClientException;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.client.exceptions.NoHostException;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.endpoint.AuthenticationMethods;
import io.micronaut.security.oauth2.endpoint.DefaultSecureEndpoint;
import io.micronaut.security.oauth2.endpoint.SecureEndpoint;
import io.micronaut.security.oauth2.endpoint.token.request.context.ClientCredentialsTokenRequestContext;
import io.micronaut.security.oauth2.endpoint.token.response.TokenResponse;
import io.micronaut.security.rules.SecurityRule;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import reactor.core.publisher.Mono;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A token endpoint url which is not an absolute http or https url fails with a {@link ConfigurationException} which
 * names the client, the setting and the value, instead of an exception which names none of them.
 */
class DefaultTokenEndpointClientUrlErrorTest {

    private static final String PROVIDER_SPEC = "DefaultTokenEndpointClientUrlErrorTestProvider";
    private static final String NAMED_CLIENT_SPEC = "DefaultTokenEndpointClientUrlErrorTestNamedClient";
    private static final String NAMED_CONFIGURATION_SPEC = "DefaultTokenEndpointClientUrlErrorTestNamedConfiguration";
    private static final String ACCESS_TOKEN = "access-token-fixture-not-a-secret";

    @Test
    void tokenUrlWithoutSchemeNamesClientPropertyAndValue() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "idp.example.com/oauth/token"))) {
            ConfigurationException e = assertConfigurationException(ctx, tokenEndpoint(ctx));
            assertEquals("Invalid token endpoint URL [idp.example.com/oauth/token] for OAuth 2.0 client [acme] "
                    + "(micronaut.security.oauth2.clients.acme.token.url): the URL has no scheme, so the request cannot be sent to any host. "
                    + "Set a URL which starts with https:// (or http://), for example [https://idp.example.com/oauth/token]. "
                    + "A URL without a scheme is only valid as a path relative to micronaut.http.services.acme.url, which is not configured.",
                e.getMessage());
            assertInstanceOf(NoAvailableServiceException.class, e.getCause());
        }
    }

    @Test
    void tokenUrlWithLeadingSlashHasNoExample() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "/oauth/token"))) {
            ConfigurationException e = assertConfigurationException(ctx, tokenEndpoint(ctx));
            assertEquals("Invalid token endpoint URL [/oauth/token] for OAuth 2.0 client [acme] "
                    + "(micronaut.security.oauth2.clients.acme.token.url): the URL has no scheme, so the request cannot be sent to any host. "
                    + "Set a URL which starts with https:// (or http://). "
                    + "A URL without a scheme is only valid as a path relative to micronaut.http.services.acme.url, which is not configured.",
                e.getMessage());
        }
    }

    @Test
    void hostAndPortWithoutSchemeNamesClientPropertyAndValue() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "localhost:8080/token"))) {
            ConfigurationException e = assertConfigurationException(ctx, tokenEndpoint(ctx));
            assertEquals("Invalid token endpoint URL [localhost:8080/token] for OAuth 2.0 client [acme] "
                    + "(micronaut.security.oauth2.clients.acme.token.url): it is not an absolute http or https URL with a host. "
                    + "It is read as a URL with the scheme [localhost], not as a host name. "
                    + "Set a URL which starts with https:// (or http://), for example [https://localhost:8080/token].",
                e.getMessage());
            // Micronaut HTTP Client 5.2 fails with a NullPointerException for an opaque url; NoHostException is the documented failure
            assertTrue(e.getCause() instanceof NullPointerException || e.getCause() instanceof NoHostException, e.getCause().toString());
        }
    }

    @Test
    void httpsUrlWithoutHost() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "https:///oauth/token"))) {
            ConfigurationException e = assertConfigurationException(ctx, tokenEndpoint(ctx));
            assertEquals("Invalid token endpoint URL [https:///oauth/token] for OAuth 2.0 client [acme] "
                    + "(micronaut.security.oauth2.clients.acme.token.url): it is not an absolute http or https URL with a host. "
                    + "Put the host name after https://.",
                e.getMessage());
            assertInstanceOf(NoHostException.class, e.getCause());
        }
    }

    @Test
    void credentialsInTheValueAreNotEchoed() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "user:fixture-password@idp.example.com/token"))) {
            ConfigurationException e = assertConfigurationException(ctx, tokenEndpoint(ctx));
            assertFalse(e.getMessage().contains("fixture-password"), e.getMessage());
            assertFalse(e.getMessage().contains("user:"), e.getMessage());
            assertEquals("Invalid token endpoint URL [***@idp.example.com/token] for OAuth 2.0 client [acme] "
                    + "(micronaut.security.oauth2.clients.acme.token.url): it is not an absolute http or https URL with a host. "
                    + "It is read as a URL with a scheme other than http or https. Set a URL which starts with https:// (or http://).",
                e.getMessage());
        }
    }

    /**
     * The client failure for this url echoes the password (URI specifies an invalid port), so it is not attached as cause.
     */
    @Test
    void hostlessHttpsUrlWithCredentialsHasNoCause() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "https://user:pw-fixture-not-a-secret@/oauth/token"))) {
            ConfigurationException e = assertConfigurationException(ctx, tokenEndpoint(ctx));
            assertInstanceOf(InvalidTokenEndpointUrlException.class, e);
            assertEquals("Invalid token endpoint URL [https://***@/oauth/token] for OAuth 2.0 client [acme] "
                    + "(micronaut.security.oauth2.clients.acme.token.url): it is not an absolute http or https URL with a host. "
                    + "Put the host name after https://.",
                e.getMessage());
            assertNull(e.getCause());
        }
    }

    @Test
    void openIdTokenUrlIsNamedWhenItIsTheSource() {
        Map<String, Object> config = clientConfig("openid.token.url", "idp.example.com/oauth/token");
        config.put("micronaut.security.oauth2.clients.acme.openid.fetch-configuration", false);
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            ConfigurationException e = assertConfigurationException(ctx, endpoint("idp.example.com/oauth/token"));
            assertTrue(e.getMessage().contains("(micronaut.security.oauth2.clients.acme.openid.token.url)"), e.getMessage());
        }
    }

    @Test
    void providerMetadataIsNamedWhenNoPropertyMatches() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "https://idp.example.com/oauth/token"))) {
            ConfigurationException e = assertConfigurationException(ctx, endpoint("idp.example.com/metadata/token"));
            assertTrue(e.getMessage().startsWith("Invalid token endpoint URL [idp.example.com/metadata/token] for OAuth 2.0 client [acme] "
                + "(the token_endpoint of the OpenID provider metadata): "), e.getMessage());
        }
    }

    @Test
    void programmaticClientConfigurationHasNoPropertyName() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            OauthClientConfiguration clientConfiguration = OauthClientConfiguration.builder()
                .name("built")
                .clientId("client-id-fixture")
                .token("idp.example.com/oauth/token")
                .build();
            TokenEndpointClient client = ctx.getBean(TokenEndpointClient.class);
            ClientCredentialsTokenRequestContext context = new ClientCredentialsTokenRequestContext("read", clientConfiguration.getTokenEndpoint(), clientConfiguration);
            ConfigurationException e = assertThrows(ConfigurationException.class, () -> Mono.from(client.sendRequest(context)).block());
            assertTrue(e.getMessage().startsWith("Invalid token endpoint URL [idp.example.com/oauth/token] for OAuth 2.0 client [built] "
                + "(the token.url of the client configuration created in code): "), e.getMessage());
        }
    }

    @Test
    void relativeUrlWithNamedServiceStillWorks() {
        try (EmbeddedServer provider = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", PROVIDER_SPEC))) {
            Map<String, Object> config = clientConfig("token.url", "/oauth/token");
            config.put("micronaut.http.services.acme.url", provider.getURL().toString());
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                TokenResponse response = send(ctx, tokenEndpoint(ctx));
                assertNotNull(response);
                assertEquals(ACCESS_TOKEN, response.getAccessToken());
            }
        }
    }

    @Test
    void failureFromTheNamedServiceIsNotRewritten() {
        try (EmbeddedServer provider = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", PROVIDER_SPEC))) {
            Map<String, Object> config = clientConfig("token.url", "/oauth/failing-token");
            config.put("micronaut.http.services.acme.url", provider.getURL().toString());
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                SecureEndpoint endpoint = tokenEndpoint(ctx);
                assertThrows(HttpClientResponseException.class, () -> send(ctx, endpoint));
            }
        }
    }

    /**
     * A service named after the client but without a url: the failure is about the service, not the token endpoint url.
     */
    @Test
    void namedServiceWithoutUrlIsNotRewritten() {
        Map<String, Object> config = clientConfig("token.url", "idp.example.com/oauth/token");
        config.put("micronaut.http.services.acme.read-timeout", "5s");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            SecureEndpoint endpoint = tokenEndpoint(ctx);
            assertThrows(NoAvailableServiceException.class, () -> send(ctx, endpoint));
        }
    }

    @Test
    void connectionFailureToAnAbsoluteUrlIsNotRewritten() {
        String url = "http://localhost:" + SocketUtils.findAvailableTcpPort() + "/oauth/token";
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", url))) {
            SecureEndpoint endpoint = tokenEndpoint(ctx);
            HttpClientException e = assertThrows(HttpClientException.class, () -> send(ctx, endpoint));
            assertFalse(e instanceof NoHostException);
        }
    }

    /**
     * A scheme other than http or https: the client tries to connect, and the connection failure is not rewritten.
     */
    @Test
    void connectionFailureWithAnotherSchemeIsNotRewritten() {
        String url = "htps://localhost:" + SocketUtils.findAvailableTcpPort() + "/oauth/token";
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", url))) {
            SecureEndpoint endpoint = tokenEndpoint(ctx);
            assertThrows(HttpClientException.class, () -> send(ctx, endpoint));
        }
    }

    @Test
    void callerSuppliedClientWithBaseUrlAndRelativeEndpointStillWorks() {
        try (EmbeddedServer provider = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", PROVIDER_SPEC))) {
            try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "/oauth/token"));
                 HttpClient httpClient = HttpClient.create(provider.getURL())) {
                DefaultTokenEndpointClient client = new DefaultTokenEndpointClient(httpClient);
                ClientCredentialsTokenRequestContext context = new ClientCredentialsTokenRequestContext("read", tokenEndpoint(ctx), clientConfiguration(ctx));
                TokenResponse response = Mono.from(client.sendRequest(context)).block();
                assertNotNull(response);
                assertEquals(ACCESS_TOKEN, response.getAccessToken());
            }
        }
    }

    /**
     * A caller-supplied client may resolve a relative url in its own way, so the failure is not described as a missing service.
     */
    @Test
    void callerSuppliedClientWithoutBaseUrlIsNotRewrittenForARelativeUrl() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "idp.example.com/oauth/token"));
             HttpClient httpClient = HttpClient.create(null)) {
            DefaultTokenEndpointClient client = new DefaultTokenEndpointClient(httpClient);
            ClientCredentialsTokenRequestContext context = new ClientCredentialsTokenRequestContext("read", tokenEndpoint(ctx), clientConfiguration(ctx));
            // HttpClient.create(null) has no load balancer to resolve a relative url against
            assertThrows(NoHostException.class, () -> Mono.from(client.sendRequest(context)).block());
        }
    }

    /**
     * Decision 5: an HttpClient bean named after the client means the relative url is meant for a service, so the failure
     * is not rewritten.
     */
    @Test
    void namedHttpClientBeanIsNotRewritten() {
        Map<String, Object> config = clientConfig("token.url", "/oauth/token");
        config.put("spec.name", NAMED_CLIENT_SPEC);
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertTrue(ctx.containsBean(HttpClient.class, Qualifiers.byName("acme")));
            SecureEndpoint endpoint = tokenEndpoint(ctx);
            assertThrows(NoAvailableServiceException.class, () -> send(ctx, endpoint));
        }
    }

    /**
     * Decision 5: an HttpClientConfiguration bean named after the client, other than micronaut.http.services, is a named service too.
     */
    @Test
    void namedHttpClientConfigurationBeanIsNotRewritten() {
        Map<String, Object> config = clientConfig("token.url", "/oauth/token");
        config.put("spec.name", NAMED_CONFIGURATION_SPEC);
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertInstanceOf(DefaultHttpClientConfiguration.class, ctx.getBean(HttpClientConfiguration.class, Qualifiers.byName("acme")));
            SecureEndpoint endpoint = tokenEndpoint(ctx);
            assertThrows(NoAvailableServiceException.class, () -> send(ctx, endpoint));
        }
    }

    /**
     * token.url wins when token.url and openid.token.url hold the same value.
     */
    @Test
    void tokenUrlIsNamedBeforeOpenIdTokenUrl() {
        Map<String, Object> config = clientConfig("token.url", "idp.example.com/oauth/token");
        config.put("micronaut.security.oauth2.clients.acme.openid.token.url", "idp.example.com/oauth/token");
        config.put("micronaut.security.oauth2.clients.acme.openid.fetch-configuration", false);
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            ConfigurationException e = assertConfigurationException(ctx, endpoint("idp.example.com/oauth/token"));
            assertTrue(e.getMessage().contains("(micronaut.security.oauth2.clients.acme.token.url)"), e.getMessage());
        }
    }

    /**
     * Names are rendered without control characters, like urls.
     */
    @Test
    void controlCharactersInTheClientNameAreReplaced() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            OauthClientConfiguration clientConfiguration = OauthClientConfiguration.builder()
                .name("built\nWARN forged")
                .clientId("client-id-fixture")
                .token("idp.example.com/oauth/token")
                .build();
            TokenEndpointClient client = ctx.getBean(TokenEndpointClient.class);
            ClientCredentialsTokenRequestContext context = new ClientCredentialsTokenRequestContext("read", clientConfiguration.getTokenEndpoint(), clientConfiguration);
            ConfigurationException e = assertThrows(ConfigurationException.class, () -> Mono.from(client.sendRequest(context)).block());
            assertFalse(e.getMessage().contains("\n"), e.getMessage());
            assertTrue(e.getMessage().contains("OAuth 2.0 client [built_WARN forged]"), e.getMessage());
            assertTrue(e.getMessage().contains("micronaut.http.services.built_WARN forged.url"), e.getMessage());
        }
    }

    @Test
    void callerSuppliedClientStillNamesAUrlWithoutHost() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "localhost:8080/token"));
             HttpClient httpClient = HttpClient.create(null)) {
            DefaultTokenEndpointClient client = new DefaultTokenEndpointClient(httpClient);
            ClientCredentialsTokenRequestContext context = new ClientCredentialsTokenRequestContext("read", tokenEndpoint(ctx), clientConfiguration(ctx));
            ConfigurationException e = assertThrows(ConfigurationException.class, () -> Mono.from(client.sendRequest(context)).block());
            assertTrue(e.getMessage().startsWith("Invalid token endpoint URL [localhost:8080/token] for OAuth 2.0 client [acme] "), e.getMessage());
        }
    }

    /**
     * A subclass may override getClient and resolve a relative url in its own way.
     */
    @Test
    void subclassIsNotRewrittenForARelativeUrl() {
        try (ApplicationContext ctx = ApplicationContext.run(clientConfig("token.url", "idp.example.com/oauth/token"))) {
            DefaultTokenEndpointClient client = new DefaultTokenEndpointClient(ctx, ctx.getBean(HttpClientConfiguration.class)) { };
            try {
                ClientCredentialsTokenRequestContext context = new ClientCredentialsTokenRequestContext("read", tokenEndpoint(ctx), clientConfiguration(ctx));
                assertThrows(NoAvailableServiceException.class, () -> Mono.from(client.sendRequest(context)).block());
            } finally {
                client.close();
            }
        }
    }

    /**
     * A client configuration which fails while the failure is described must not hide the failure of the token request.
     */
    @Test
    void failureWhileDescribingKeepsTheOriginalFailure() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            OauthClientConfiguration clientConfiguration = Mockito.mock(OauthClientConfiguration.class);
            Mockito.when(clientConfiguration.getName()).thenReturn("acme");
            Mockito.when(clientConfiguration.getToken()).thenThrow(new IllegalStateException("broken configuration"));
            TokenEndpointClient client = ctx.getBean(TokenEndpointClient.class);
            ClientCredentialsTokenRequestContext context = new ClientCredentialsTokenRequestContext("read",
                new DefaultSecureEndpoint("idp.example.com/oauth/token", Set.of(AuthenticationMethods.NONE)), clientConfiguration);
            assertThrows(NoAvailableServiceException.class, () -> Mono.from(client.sendRequest(context)).block());
        }
    }

    private static Map<String, Object> clientConfig(String urlProperty, String url) {
        Map<String, Object> config = new HashMap<>();
        config.put("spec.name", "DefaultTokenEndpointClientUrlErrorTest");
        config.put("micronaut.security.oauth2.clients.acme.client-id", "client-id-fixture");
        config.put("micronaut.security.oauth2.clients.acme.client-secret", "client-secret-fixture-not-a-secret");
        config.put("micronaut.security.oauth2.clients.acme." + urlProperty, url);
        return config;
    }

    private static OauthClientConfiguration clientConfiguration(ApplicationContext ctx) {
        return ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName("acme"));
    }

    private static SecureEndpoint tokenEndpoint(ApplicationContext ctx) {
        return clientConfiguration(ctx).getTokenEndpoint();
    }

    private static SecureEndpoint endpoint(String url) {
        return new DefaultSecureEndpoint(url, Set.of(AuthenticationMethods.CLIENT_SECRET_BASIC));
    }

    private static TokenResponse send(ApplicationContext ctx, SecureEndpoint endpoint) {
        TokenEndpointClient client = ctx.getBean(TokenEndpointClient.class);
        return Mono.from(client.sendRequest(new ClientCredentialsTokenRequestContext("read", endpoint, clientConfiguration(ctx)))).block();
    }

    private static ConfigurationException assertConfigurationException(ApplicationContext ctx, SecureEndpoint endpoint) {
        return assertThrows(ConfigurationException.class, () -> send(ctx, endpoint));
    }

    @Requires(property = "spec.name", value = NAMED_CLIENT_SPEC)
    @Factory
    static class NamedClientFactory {
        @Bean(preDestroy = "close")
        @Singleton
        @Named("acme")
        HttpClient acmeClient(BeanContext beanContext) {
            return beanContext.createBean(HttpClient.class, LoadBalancer.empty(), new DefaultHttpClientConfiguration());
        }
    }

    @Requires(property = "spec.name", value = NAMED_CONFIGURATION_SPEC)
    @Factory
    static class NamedConfigurationFactory {
        @Singleton
        @Named("acme")
        DefaultHttpClientConfiguration acmeConfiguration() {
            return new DefaultHttpClientConfiguration();
        }
    }

    @Requires(property = "spec.name", value = PROVIDER_SPEC)
    @Controller
    static class ProviderController {

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
        @Post("/oauth/token")
        Map<String, Object> token() {
            return Map.of("access_token", ACCESS_TOKEN, "token_type", "Bearer", "expires_in", 3600);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
        @Post("/oauth/failing-token")
        HttpResponse<?> failingToken() {
            return HttpResponse.serverError();
        }
    }
}
