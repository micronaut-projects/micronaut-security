package io.micronaut.security.token.jwt.signature.jwks;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.IThrowableProxy;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Bean;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.io.socket.SocketUtils;
import io.micronaut.discovery.exceptions.NoAvailableServiceException;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.http.client.HttpClientRegistry;
import io.micronaut.http.client.exceptions.NoHostException;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.security.token.jwt.nimbus.ReactiveJwksSignature;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A JWKS url which is not an absolute http or https url is named in a log entry; the failure itself is not changed.
 */
class HttpClientJwksClientUrlErrorTest {

    private static final String PROVIDER_SPEC = "HttpClientJwksClientUrlErrorTestProvider";
    private static final String SECRET = "s3cret-fixture-not-a-secret";
    private static final String NAMED_CLIENT_SPEC = "HttpClientJwksClientUrlErrorTestNamedClient";
    private static final String JWKS = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"fixture\",\"k\":\"Zml4dHVyZS1ub3QtYS1zZWNyZXQ\"}]}";

    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private final List<Logger> loggers = List.of(
        (Logger) LoggerFactory.getLogger(HttpClientJwksClient.class),
        (Logger) LoggerFactory.getLogger(DefaultJwkSetFetcher.class));

    @BeforeEach
    void attachAppender() {
        appender.start();
        loggers.forEach(logger -> logger.addAppender(appender));
    }

    @AfterEach
    void detachAppender() {
        loggers.forEach(logger -> logger.detachAppender(appender));
        appender.stop();
    }

    @Test
    void urlWithoutSchemeIsNamed() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            // the failure is not changed: the hint is logged
            assertThrows(NoAvailableServiceException.class, () -> Mono.from(jwksClient.load("idp", "example.com/keys")).block());
            assertEquals("Invalid JWKS URL [example.com/keys] for provider [idp]: it is not an absolute http or https URL. "
                + "Set a URL which starts with https:// (or http://), for example [https://example.com/keys].",
                single(Level.WARN, HttpClientJwksClient.class).getFormattedMessage());
        }
    }

    @Test
    void urlWithoutSchemeAndWithoutProvider() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            assertThrows(NoAvailableServiceException.class, () -> Mono.from(jwksClient.load(null, "example.com/keys")).block());
            assertEquals("Invalid JWKS URL [example.com/keys]: it is not an absolute http or https URL. "
                + "Set a URL which starts with https:// (or http://), for example [https://example.com/keys].",
                single(Level.WARN, HttpClientJwksClient.class).getFormattedMessage());
        }
    }

    @Test
    void hostAndPortWithoutSchemeIsNamed() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            RuntimeException e = assertThrows(RuntimeException.class, () -> Mono.from(jwksClient.load("idp", "localhost:8080/keys")).block());
            // Micronaut HTTP Client 5.2 fails with a NullPointerException for an opaque url; NoHostException is the documented failure
            assertTrue(e instanceof NullPointerException || e instanceof NoHostException, e.toString());
            assertEquals("Invalid JWKS URL [localhost:8080/keys] for provider [idp]: it is not an absolute http or https URL. "
                + "It is read as a URL with the scheme [localhost], not as a host name. "
                + "Set a URL which starts with https:// (or http://), for example [https://localhost:8080/keys].",
                single(Level.WARN, HttpClientJwksClient.class).getFormattedMessage());
        }
    }

    /**
     * A NoHostException is an HttpClientException, which the client logs and turns into an empty result: that does not change,
     * but the log names the url.
     */
    @Test
    void httpsUrlWithoutHostIsNamedInTheLog() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            Optional<String> result = Mono.from(jwksClient.load("idp", "https:///keys")).blockOptional();
            assertTrue(result.isEmpty());
            ILoggingEvent event = single(Level.ERROR);
            assertEquals("Invalid JWKS URL [https:///keys] for provider [idp]: it is not an absolute http or https URL. "
                + "Put the host name after https://.", event.getFormattedMessage());
            assertEquals(NoHostException.class.getName(), event.getThrowableProxy().getClassName());
        }
    }

    @Test
    void fetcherFailureIsPrecededByTheHint() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            DefaultJwkSetFetcher fetcher = ctx.getBean(DefaultJwkSetFetcher.class);
            Optional<JWKSet> jwkSet = Mono.from(fetcher.fetch("idp", "example.com/keys")).blockOptional();
            // the cache-backed fetcher answers an empty JWK Set instead of an empty result
            assertTrue(jwkSet.map(set -> set.getKeys().isEmpty()).orElse(true), jwkSet.toString());
            assertEquals("Invalid JWKS URL [example.com/keys] for provider [idp]: it is not an absolute http or https URL. "
                + "Set a URL which starts with https:// (or http://), for example [https://example.com/keys].",
                single(Level.WARN, HttpClientJwksClient.class).getFormattedMessage());
            assertEquals("Failed to retrieve JWK Set from example.com/keys: io.micronaut.discovery.exceptions.NoAvailableServiceException: "
                + "No available services for ID: Load balancer contains no servers",
                single(Level.WARN, DefaultJwkSetFetcher.class).getFormattedMessage());
        }
    }

    @Test
    void relativePathAdvisesTheNamedService() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            assertThrows(NoAvailableServiceException.class, () -> Mono.from(jwksClient.load("idp", "/keys")).block());
            assertEquals("Invalid JWKS URL [/keys] for provider [idp]: it is not an absolute http or https URL. "
                + "Set a URL which starts with https:// (or http://), or configure micronaut.http.services.idp.url if the value is meant as a relative path.",
                single(Level.WARN, HttpClientJwksClient.class).getFormattedMessage());
        }
    }

    /**
     * The provider name in the hint is the name of the JWKS configuration, as ReactiveJwksSignature passes it.
     */
    @Test
    void signatureConfigurationNameIsTheProvider() throws Exception {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of(
            "micronaut.security.token.jwt.signatures.jwks.myjwks.url", "idp.example.com/keys"))) {
            ReactiveJwksSignature signature = ctx.getBean(ReactiveJwksSignature.class, Qualifiers.byName("myjwks"));
            assertEquals(Boolean.FALSE, Mono.from(signature.verify(signedJwt())).block());
            assertEquals("Invalid JWKS URL [idp.example.com/keys] for provider [myjwks]: it is not an absolute http or https URL. "
                    + "Set a URL which starts with https:// (or http://), for example [https://idp.example.com/keys].",
                single(Level.WARN, HttpClientJwksClient.class).getFormattedMessage());
        }
    }

    @Test
    void controlCharactersInTheProviderNameAreReplaced() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            assertThrows(NoAvailableServiceException.class, () -> Mono.from(jwksClient.load("i\nd", "/keys")).block());
            assertEquals("Invalid JWKS URL [/keys] for provider [i_d]: it is not an absolute http or https URL. "
                    + "Set a URL which starts with https:// (or http://), or configure micronaut.http.services.i_d.url if the value is meant as a relative path.",
                single(Level.WARN, HttpClientJwksClient.class).getFormattedMessage());
        }
    }

    static SignedJWT signedJwt() throws JOSEException {
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder().subject("fixture").build());
        jwt.sign(new MACSigner("fixture-not-a-secret-fixture-not-a-secret".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        return jwt;
    }

    /**
     * Decision 5: an HttpClient bean named after the provider silences the hint for a url without a scheme.
     */
    @Test
    void namedHttpClientBeanGetsNoHint() {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of("spec.name", NAMED_CLIENT_SPEC))) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            assertThrows(NoAvailableServiceException.class, () -> Mono.from(jwksClient.load("idp", "example.com/keys")).block());
            assertEquals(List.of(), appender.list.stream().filter(e -> e.getLevel() == Level.WARN).toList());
        }
    }

    /**
     * Neither the hint nor the following log entry of the fetcher echoes credentials or keys of the url.
     */
    @Test
    void credentialsAndQueryAreNotLogged() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            DefaultJwkSetFetcher fetcher = ctx.getBean(DefaultJwkSetFetcher.class);
            Mono.from(fetcher.fetch("idp", "user:" + SECRET + "@idp.example.com/keys?api_key=" + SECRET)).blockOptional();
            assertEquals(2, appender.list.size(), appender.list.toString());
            assertNothingEchoes();
            String failure = single(Level.WARN, DefaultJwkSetFetcher.class).getFormattedMessage();
            assertTrue(failure.startsWith("Failed to retrieve JWK Set from ***@idp.example.com/keys?***: "), failure);
        }
    }

    /**
     * For an https url whose user information hides the host, the client failure echoes the password: it is not logged.
     */
    @Test
    void hostlessHttpsUrlWithCredentialsLogsTheHintWithoutTheFailure() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            assertTrue(Mono.from(jwksClient.load("idp", "https://user:" + SECRET + "@/keys")).blockOptional().isEmpty());
            ILoggingEvent event = single(Level.ERROR);
            assertEquals("Invalid JWKS URL [https://***@/keys] for provider [idp]: it is not an absolute http or https URL. "
                + "Put the host name after https://.", event.getFormattedMessage());
            assertNull(event.getThrowableProxy());
            assertNothingEchoes();
        }
    }

    private void assertNothingEchoes() {
        for (ILoggingEvent event : appender.list) {
            assertFalse(event.getFormattedMessage().contains(SECRET), event.getFormattedMessage());
            for (IThrowableProxy t = event.getThrowableProxy(); t != null; t = t.getCause()) {
                assertFalse(String.valueOf(t.getMessage()).contains(SECRET), t.getMessage());
            }
        }
    }

    @Test
    void relativeUrlWithNamedServiceStillLoads() {
        try (EmbeddedServer provider = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", PROVIDER_SPEC))) {
            try (ApplicationContext ctx = ApplicationContext.run(Map.of("micronaut.http.services.idp.url", provider.getURL().toString()))) {
                JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
                assertEquals(JWKS, Mono.from(jwksClient.load("idp", "/keys")).block());
            }
        }
    }

    /**
     * A service named after the provider but without a url: the failure is about the service, not the JWKS url.
     */
    @Test
    void namedServiceWithoutUrlIsNotRewritten() {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of("micronaut.http.services.idp.read-timeout", "5s"))) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            assertThrows(NoAvailableServiceException.class, () -> Mono.from(jwksClient.load("idp", "example.com/keys")).block());
        }
    }

    @Test
    void connectionFailureToAnAbsoluteUrlIsNotRewritten() {
        String url = "http://localhost:" + SocketUtils.findAvailableTcpPort() + "/keys";
        try (ApplicationContext ctx = ApplicationContext.run()) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            assertTrue(Mono.from(jwksClient.load("idp", url)).blockOptional().isEmpty());
            assertEquals("Exception loading JWK from " + url, single(Level.ERROR).getFormattedMessage());
        }
    }

    @Test
    void connectionFailureWithAnotherSchemeIsNotRewritten() {
        String url = "htps://localhost:" + SocketUtils.findAvailableTcpPort() + "/keys";
        try (ApplicationContext ctx = ApplicationContext.run()) {
            JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
            assertTrue(Mono.from(jwksClient.load("idp", url)).blockOptional().isEmpty());
            assertEquals("Exception loading JWK from " + url, single(Level.ERROR).getFormattedMessage());
        }
    }

    @Test
    void failureFromTheNamedServiceIsNotRewritten() {
        try (EmbeddedServer provider = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", PROVIDER_SPEC))) {
            try (ApplicationContext ctx = ApplicationContext.run(Map.of("micronaut.http.services.idp.url", provider.getURL().toString()))) {
                JwksClient jwksClient = ctx.getBean(HttpClientJwksClient.class);
                assertTrue(Mono.from(jwksClient.load("idp", "/failing-keys")).blockOptional().isEmpty());
                assertEquals("Exception loading JWK from /failing-keys", single(Level.ERROR).getFormattedMessage());
            }
        }
    }

    /**
     * A subclass may override getClient and resolve a relative url in its own way.
     */
    @Test
    void subclassGetsNoHint() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            HttpClientJwksClient jwksClient = new HttpClientJwksClient(ctx, ctx.getBean(HttpClientRegistry.class), ctx.getBean(HttpClientConfiguration.class)) { };
            try {
                assertThrows(NoAvailableServiceException.class, () -> Mono.from(jwksClient.load("idp", "example.com/keys")).block());
                assertEquals(List.of(), appender.list.stream().filter(e -> e.getLevel() == Level.WARN).toList());
            } finally {
                jwksClient.close();
            }
        }
    }

    private ILoggingEvent single(Level level, Class<?> loggerClass) {
        List<ILoggingEvent> events = appender.list.stream()
            .filter(e -> e.getLevel() == level && e.getLoggerName().equals(loggerClass.getName()))
            .toList();
        assertEquals(1, events.size(), events.toString());
        return events.get(0);
    }

    private ILoggingEvent single(Level level) {
        List<ILoggingEvent> events = appender.list.stream().filter(e -> e.getLevel() == level).toList();
        assertEquals(1, events.size(), events.toString());
        return events.get(0);
    }

    @Requires(property = "spec.name", value = NAMED_CLIENT_SPEC)
    @Factory
    static class NamedClientFactory {
        @Bean(preDestroy = "close")
        @Singleton
        @Named("idp")
        HttpClient idpClient(BeanContext beanContext) {
            return beanContext.createBean(HttpClient.class, LoadBalancer.empty(), new DefaultHttpClientConfiguration());
        }
    }

    @Requires(property = "spec.name", value = PROVIDER_SPEC)
    @Controller
    static class ProviderController {
        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get("/keys")
        String keys() {
            return JWKS;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get("/failing-keys")
        HttpResponse<?> failingKeys() {
            return HttpResponse.serverError();
        }
    }
}
