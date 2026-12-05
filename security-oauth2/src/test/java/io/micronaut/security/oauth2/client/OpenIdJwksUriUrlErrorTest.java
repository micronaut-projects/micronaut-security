package io.micronaut.security.oauth2.client;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.context.ApplicationContext;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.security.token.jwt.nimbus.ReactiveJwksSignature;
import io.micronaut.security.token.jwt.signature.jwks.HttpClientJwksClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * An openid.jwks-uri which is not an absolute http or https url is named with the OAuth 2.0 client name as provider.
 */
class OpenIdJwksUriUrlErrorTest {

    private static final String ISSUER = "https://idp.example.com";

    private final Logger logger = (Logger) LoggerFactory.getLogger(HttpClientJwksClient.class);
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

    @Test
    void jwksUriIsNamedWithTheClientName() throws Exception {
        try (ApplicationContext ctx = ApplicationContext.run(Map.of(
            "micronaut.security.authentication", "idtoken",
            "micronaut.security.oauth2.clients.acme.openid.fetch-configuration", false,
            "micronaut.security.oauth2.clients.acme.client-id", "client-id-fixture",
            "micronaut.security.oauth2.clients.acme.openid.issuer", ISSUER,
            "micronaut.security.oauth2.clients.acme.openid.jwks-uri", "idp.example.com/keys"))) {
            // the metadata is built from configuration (fetch-configuration is off); create it before the signature uses it
            assertEquals("idp.example.com/keys", ctx.getBean(DefaultOpenIdProviderMetadata.class, Qualifiers.byName("acme")).getJwksUri());
            ReactiveJwksSignature signature = ctx.getBean(ReactiveJwksSignature.class, Qualifiers.byName("acme"));
            SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder().issuer(ISSUER).subject("fixture").build());
            jwt.sign(new MACSigner("fixture-not-a-secret-fixture-not-a-secret".getBytes(StandardCharsets.UTF_8)));
            assertEquals(Boolean.FALSE, Mono.from(signature.verify(jwt)).block());
            List<String> warnings = appender.list.stream().filter(e -> e.getLevel() == Level.WARN).map(ILoggingEvent::getFormattedMessage).toList();
            assertEquals(List.of("Invalid JWKS URL [idp.example.com/keys] for provider [acme]: it is not an absolute http or https URL. "
                + "Set a URL which starts with https:// (or http://), for example [https://idp.example.com/keys]."), warnings);
        }
    }
}
