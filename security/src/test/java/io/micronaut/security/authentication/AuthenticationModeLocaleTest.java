package io.micronaut.security.authentication;

import io.micronaut.context.ApplicationContext;
import io.micronaut.security.token.cookie.CookieTokenReader;
import io.micronaut.security.token.cookie.TokenCookieClearerLogoutHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * In the Turkish locale {@code "I".toLowerCase()} is a dotless {@code ı}, so the authentication modes must not depend
 * on the default locale.
 */
class AuthenticationModeLocaleTest {

    private static final Locale TURKISH = Locale.forLanguageTag("tr-TR");

    private Locale defaultLocale;

    @BeforeEach
    void useTurkishLocale() {
        defaultLocale = Locale.getDefault();
        Locale.setDefault(TURKISH);
    }

    @AfterEach
    void restoreLocale() {
        Locale.setDefault(defaultLocale);
    }

    @Test
    void toStringDoesNotDependOnTheDefaultLocale() {
        assertEquals("bearer", AuthenticationMode.BEARER.toString());
        assertEquals("cookie", AuthenticationMode.COOKIE.toString());
        assertEquals("idtoken", AuthenticationMode.IDTOKEN.toString());
        assertEquals("session", AuthenticationMode.SESSION.toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"cookie", "idtoken"})
    void cookieBasedBeansAreRegisteredInTheTurkishLocale(String mode) {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.authentication", mode))) {
            assertTrue(context.containsBean(CookieTokenReader.class));
            assertTrue(context.containsBean(TokenCookieClearerLogoutHandler.class));
        }
    }
}
