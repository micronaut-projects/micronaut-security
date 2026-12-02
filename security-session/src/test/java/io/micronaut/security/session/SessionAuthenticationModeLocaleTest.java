package io.micronaut.security.session;

import io.micronaut.context.ApplicationContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * In the Turkish locale {@code "I".toLowerCase()} is a dotless {@code ı}, so the session authentication mode must not
 * depend on the default locale.
 */
class SessionAuthenticationModeLocaleTest {

    private static final Locale TURKISH = Locale.forLanguageTag("tr-TR");

    private Locale defaultLocale;
    private Locale defaultDisplayLocale;
    private Locale defaultFormatLocale;

    @BeforeEach
    void useTurkishLocale() {
        defaultLocale = Locale.getDefault();
        defaultDisplayLocale = Locale.getDefault(Locale.Category.DISPLAY);
        defaultFormatLocale = Locale.getDefault(Locale.Category.FORMAT);
        Locale.setDefault(TURKISH);
    }

    @AfterEach
    void restoreLocale() {
        Locale.setDefault(defaultLocale);
        Locale.setDefault(Locale.Category.DISPLAY, defaultDisplayLocale);
        Locale.setDefault(Locale.Category.FORMAT, defaultFormatLocale);
    }

    @Test
    void sessionBeansAreRegisteredInTheTurkishLocale() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.authentication", "session"))) {
            assertTrue(context.containsBean(SessionLoginHandler.class));
            assertTrue(context.containsBean(SessionLogoutHandler.class));
        }
    }
}
