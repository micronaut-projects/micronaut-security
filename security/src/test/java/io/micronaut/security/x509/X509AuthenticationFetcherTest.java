package io.micronaut.security.x509;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpRequestWrapper;
import io.micronaut.security.authentication.Authentication;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.InputStream;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Optional;
import javax.security.auth.x500.X500Principal;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class X509AuthenticationFetcherTest {

    /**
     * Certificate whose subject DN is {@code CN=x509test}.
     */
    private static X509Certificate certificate;

    @BeforeAll
    static void loadCertificate() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream inputStream = X509AuthenticationFetcherTest.class.getResourceAsStream("/ssl/x509/client.p12")) {
            keyStore.load(inputStream, "secret".toCharArray());
        }
        certificate = (X509Certificate) keyStore.getCertificate("client");
    }

    @Test
    void nameIsExtractedWithTheCapturingGroup() {
        assertEquals(Optional.of("x509test"), extractName(X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX));
    }

    @Test
    void nameIsEmptyIfTheRegexDoesNotMatch() {
        assertEquals(Optional.empty(), extractName("OU=(.*?)(?:,|$)"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "CN=(.*?)",
            "CN=(\\s*)"
    })
    void nameIsEmptyIfTheCapturingGroupIsBlank(String regex) {
        assertEquals(Optional.empty(), extractName(regex));
    }

    @Test
    void anEscapedSpaceIsNotTreatedAsABlankName() {
        X509Certificate spaceCommonName = mock(X509Certificate.class);
        when(spaceCommonName.getSubjectX500Principal()).thenReturn(new X500Principal("CN=\\ "));

        Optional<String> name = new X509AuthenticationFetcher(configuration(X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX)).extractName(spaceCommonName);

        assertEquals(Optional.of("\\ "), name);
    }

    @Test
    void nameIsEmptyIfTheCapturingGroupDoesNotTakePartInTheMatch() {
        assertEquals(Optional.empty(), extractName("OU=(.*?)(?:,|$)|CN="));
    }

    @Test
    void aRequestWithAClientCertificateIsAuthenticatedWithTheCapturedName() {
        Authentication authentication = fetchAuthentication(X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX);

        X509Authentication x509Authentication = assertInstanceOf(X509Authentication.class, authentication);
        assertEquals("x509test", x509Authentication.getName());
        assertSame(certificate, x509Authentication.getCertificate());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "CN=(.*?)",
            "CN=(\\s*)",
            "OU=(.*?)(?:,|$)|CN=",
            "OU=(.*?)(?:,|$)"
    })
    void aRequestWithAClientCertificateIsNotAuthenticatedIfNoNameIsCaptured(String regex) {
        assertNull(fetchAuthentication(regex));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "CN=.*?(?:,|$)",
            "(CN)=(.*?)(?:,|$)",
            "CN=(.*?"
    })
    void aCustomConfigurationWithAnInvalidRegexIsRejected(String regex) {
        ConfigurationException e = assertThrows(ConfigurationException.class, () -> new X509AuthenticationFetcher(configuration(regex)));

        assertTrue(e.getMessage().contains(X509ConfigurationProperties.SUBJECT_DN_REGEX_PROPERTY));
        assertTrue(e.getMessage().contains(regex));
    }

    @Test
    void aSubjectDnWhichDoesNotMatchIsLoggedAtDebug() {
        List<String> messages = debugMessagesWhileExtractingName("OU=(.*?)(?:,|$)");

        assertEquals(List.of("Client certificate subject DN [CN=x509test] did not match micronaut.security.x509.subject-dn-regex [OU=(.*?)(?:,|$)]; the certificate is not authenticated"), messages);
    }

    @Test
    void aBlankCapturedNameIsLoggedAtDebug() {
        List<String> messages = debugMessagesWhileExtractingName("CN=(.*?)");

        assertEquals(List.of("micronaut.security.x509.subject-dn-regex [CN=(.*?)] matched client certificate subject DN [CN=x509test] but captured no name; the certificate is not authenticated"), messages);
    }

    @Test
    void controlCharactersOfASubjectDnAreEscapedInTheDebugLog() {
        X509Certificate forged = mock(X509Certificate.class);
        when(forged.getSubjectX500Principal()).thenReturn(new X500Principal("CN=a\\0D\\0Aforged\\1B[31m"));

        List<String> messages = debugMessagesWhileExtractingName(X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX, forged);

        assertEquals(List.of("Client certificate subject DN [CN=a\\u000D\\u000Aforged\\u001B[31m] did not match micronaut.security.x509.subject-dn-regex [CN=(.*?)(?:,|$)]; the certificate is not authenticated"), messages);
    }

    @Test
    void lineSeparatorsAndFormatCharactersOfASubjectDnAreEscapedInTheDebugLog() {
        X509Certificate forged = mock(X509Certificate.class);
        when(forged.getSubjectX500Principal()).thenReturn(new X500Principal("CN=a\u2028b\u2029c\u202Ed\u0085e" + new String(Character.toChars(0xE0001)) + "f"));

        List<String> messages = debugMessagesWhileExtractingName(X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX, forged);

        assertEquals(List.of("Client certificate subject DN [CN=a\\u2028b\\u2029c\\u202Ed\\u0085e\\uDB40\\uDC01f] did not match micronaut.security.x509.subject-dn-regex [CN=(.*?)(?:,|$)]; the certificate is not authenticated"), messages);
    }

    @Test
    void anExtractedNameIsNotLogged() {
        assertEquals(List.of(), debugMessagesWhileExtractingName(X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX));
    }

    private static List<String> debugMessagesWhileExtractingName(String regex) {
        return debugMessagesWhileExtractingName(regex, certificate);
    }

    private static List<String> debugMessagesWhileExtractingName(String regex, X509Certificate x509Certificate) {
        Logger logger = (Logger) LoggerFactory.getLogger(X509AuthenticationFetcher.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        Level previousLevel = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        logger.addAppender(appender);
        try {
            new X509AuthenticationFetcher(configuration(regex)).extractName(x509Certificate);
        } finally {
            logger.detachAppender(appender);
            logger.setLevel(previousLevel);
            appender.stop();
        }
        return appender.list.stream()
                .filter(event -> event.getLevel() == Level.DEBUG)
                .map(ILoggingEvent::getFormattedMessage)
                .toList();
    }

    private static Authentication fetchAuthentication(String regex) {
        HttpRequest<?> request = new HttpRequestWrapper<>(HttpRequest.GET("/")) {
            @Override
            public Optional<Certificate> getCertificate() {
                return Optional.of(certificate);
            }
        };
        return Mono.from(new X509AuthenticationFetcher(configuration(regex)).fetchAuthentication(request)).block();
    }

    private static Optional<String> extractName(String regex) {
        return new X509AuthenticationFetcher(configuration(regex)).extractName(certificate);
    }

    private static X509Configuration configuration(String regex) {
        return new X509Configuration() {
            @Override
            public String getSubjectDnRegex() {
                return regex;
            }

            @Override
            public boolean isEnabled() {
                return true;
            }
        };
    }
}
