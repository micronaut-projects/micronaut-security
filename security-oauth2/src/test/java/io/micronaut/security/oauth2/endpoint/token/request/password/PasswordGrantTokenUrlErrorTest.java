package io.micronaut.security.oauth2.endpoint.token.request.password;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.authentication.UsernamePasswordCredentials;
import io.micronaut.security.oauth2.endpoint.authorization.state.State;
import io.micronaut.security.oauth2.endpoint.token.response.OauthAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.TokenResponse;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.reactivestreams.Publisher;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * With authentication-provider-strategy ALL, the message of a provider error becomes the body of the 401 answered to an
 * anonymous caller of /login. The message which names the client, the property and the token url must not reach it.
 */
class PasswordGrantTokenUrlErrorTest {

    private static final String SPEC_NAME = "PasswordGrantTokenUrlErrorTest";
    private static final String SECRET_FIXTURE = "pw-fixture-not-a-secret";

    private final Logger logger = (Logger) LoggerFactory.getLogger(PasswordGrantTokenRequestErrors.class);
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
    }

    @ParameterizedTest
    @CsvSource({
        "ALL, token.url, idp.internal.example/token, 401",
        "ANY, token.url, idp.internal.example/token, 500",
        "ALL, openid.token.url, idp.internal.example/token, 401",
        "ALL, token.url, https://user:" + SECRET_FIXTURE + "@/token, 401",
    })
    void loginResponseDoesNotCarryTheConfiguration(String strategy, String property, String url, int status) {
        Map<String, Object> config = new HashMap<>(CollectionUtils.mapOf(
            "spec.name", SPEC_NAME,
            "micronaut.security.authentication", "bearer",
            "micronaut.security.authentication-provider-strategy", strategy,
            "micronaut.security.token.jwt.signatures.secret.generator.secret", "test-fixture-not-a-secret-test-fixture-not-a-secret",
            "micronaut.security.oauth2.clients.acme.grant-type", "password",
            "micronaut.security.oauth2.clients.acme." + property, url,
            "micronaut.security.oauth2.clients.acme.client-id", "client-id-fixture",
            "micronaut.security.oauth2.clients.acme.client-secret", "client-secret-fixture-not-a-secret"));
        if (property.startsWith("openid.")) {
            config.put("micronaut.security.oauth2.clients.acme.openid.issuer", "https://idp.example.com");
            config.put("micronaut.security.oauth2.clients.acme.openid.fetch-configuration", false);
        }
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, config);
             HttpClient client = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            HttpClientResponseException e = assertThrows(HttpClientResponseException.class, () ->
                client.toBlocking().exchange(HttpRequest.POST("/login", new UsernamePasswordCredentials("user", "password-fixture")), String.class));

            assertEquals(HttpStatus.valueOf(status), e.getStatus());
            String body = e.getResponse().getBody(String.class).orElse("");
            assertFalse(body.contains("idp.internal.example"), body);
            assertFalse(body.contains("micronaut.security.oauth2"), body);
            assertFalse(body.contains("micronaut.http.services"), body);
            assertFalse(body.contains(SECRET_FIXTURE), body);

            // the operator still gets the message
            List<String> errors = appender.list.stream().filter(event -> event.getLevel() == Level.ERROR).map(ILoggingEvent::getFormattedMessage).toList();
            assertEquals(1, errors.size(), errors.toString());
            assertTrue(errors.get(0).startsWith("Invalid token endpoint URL ["), errors.get(0));
            assertTrue(errors.get(0).contains("(micronaut.security.oauth2.clients.acme." + property + ")"), errors.get(0));
            assertFalse(errors.get(0).contains(SECRET_FIXTURE), errors.get(0));
        }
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
