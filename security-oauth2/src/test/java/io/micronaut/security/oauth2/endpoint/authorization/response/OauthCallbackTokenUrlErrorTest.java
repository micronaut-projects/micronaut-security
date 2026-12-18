package io.micronaut.security.oauth2.endpoint.authorization.response;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.IThrowableProxy;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.uri.QueryStringDecoder;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.endpoint.authorization.state.State;
import io.micronaut.security.oauth2.endpoint.token.request.InvalidTokenEndpointUrlException;
import io.micronaut.security.oauth2.endpoint.token.response.OauthAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.TokenResponse;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the user and the operator see when the callback cannot redeem the code because token.url has no scheme: the
 * response is a server error, as it was with NoAvailableServiceException, and the logged error names the token url.
 */
class OauthCallbackTokenUrlErrorTest {

    private static final String SPEC_NAME = "OauthCallbackTokenUrlErrorTest";

    private final Logger rootLogger = (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();

    @BeforeEach
    void attachAppender() {
        appender.start();
        rootLogger.addAppender(appender);
    }

    @AfterEach
    void detachAppender() {
        rootLogger.detachAppender(appender);
        appender.stop();
    }

    @Test
    void callbackFailsWithAServerErrorWhichNamesTheTokenUrl() {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, CollectionUtils.mapOf(
            "spec.name", SPEC_NAME,
            "micronaut.security.authentication", "cookie",
            "micronaut.http.client.follow-redirects", false,
            "micronaut.security.token.jwt.signatures.secret.generator.secret", "test-fixture-not-a-secret-test-fixture-not-a-secret",
            "micronaut.security.oauth2.clients.acme.authorization.url", "https://idp.example.com/authorize",
            "micronaut.security.oauth2.clients.acme.token.url", "idp.example.com/token",
            "micronaut.security.oauth2.clients.acme.client-id", "client-id-fixture",
            "micronaut.security.oauth2.clients.acme.client-secret", "client-secret-fixture-not-a-secret"));
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            HttpResponse<?> login = client.exchange(HttpRequest.GET("/oauth/login/acme"));
            assertEquals(HttpStatus.FOUND, login.status());
            String location = login.getHeaders().get(HttpHeaders.LOCATION);
            assertNotNull(location);
            String state = new QueryStringDecoder(location).parameters().get("state").get(0);
            Cookie stateCookie = login.getCookies().get("OAUTH2_STATE");
            assertNotNull(stateCookie);

            HttpRequest<?> callback = HttpRequest.POST("/oauth/callback/acme", Map.of("code", "code-fixture", "state", state))
                .cookie(stateCookie)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED);
            HttpClientResponseException e = assertThrows(HttpClientResponseException.class, () -> client.exchange(callback));

            assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, e.getStatus());
            assertNull(e.getResponse().getCookies().get("JWT"));
            // with the default micronaut.server.error-response-include-message the response does not carry the message
            String body = e.getResponse().getBody(String.class).orElse("");
            assertFalse(body.contains("idp.example.com"), body);
            assertFalse(body.contains("micronaut.security.oauth2"), body);
            assertTrue(appender.list.stream()
                    .filter(event -> event.getLevel() == Level.ERROR)
                    .map(ILoggingEvent::getThrowableProxy)
                    .anyMatch(OauthCallbackTokenUrlErrorTest::namesTheTokenUrl),
                () -> "no ERROR names the token url: " + appender.list);
        }
    }

    private static boolean namesTheTokenUrl(@Nullable IThrowableProxy throwable) {
        for (IThrowableProxy t = throwable; t != null; t = t.getCause()) {
            if ((t.getClassName().equals(ConfigurationException.class.getName()) || t.getClassName().equals(InvalidTokenEndpointUrlException.class.getName()))
                && t.getMessage().contains("(micronaut.security.oauth2.clients.acme.token.url)")) {
                return true;
            }
        }
        return false;
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    @Named("acme")
    static class AcmeAuthenticationMapper implements OauthAuthenticationMapper {
        @Override
        public Publisher<AuthenticationResponse> createAuthenticationResponse(TokenResponse tokenResponse, @Nullable State state) {
            return Mono.just(AuthenticationResponse.success("fixture"));
        }
    }
}
