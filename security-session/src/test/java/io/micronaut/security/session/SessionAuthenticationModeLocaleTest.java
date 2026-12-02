package io.micronaut.security.session;

import io.micronaut.context.ApplicationContext;
import io.micronaut.security.testutils.TurkishLocaleExtension;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * In the Turkish locale {@code "I".toLowerCase()} is a dotless {@code ı}, so the session authentication mode must not
 * depend on the default locale.
 */
@ExtendWith(TurkishLocaleExtension.class)
@ResourceLock(Resources.LOCALE)
class SessionAuthenticationModeLocaleTest {

    @Test
    void sessionBeansAreRegisteredInTheTurkishLocale() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.authentication", "session"))) {
            assertTrue(context.containsBean(SessionLoginHandler.class));
            assertTrue(context.containsBean(SessionLogoutHandler.class));
        }
    }
}
