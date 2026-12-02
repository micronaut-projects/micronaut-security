package io.micronaut.security.authentication;

import io.micronaut.context.ApplicationContext;
import io.micronaut.security.testutils.TurkishLocaleExtension;
import io.micronaut.security.token.cookie.CookieTokenReader;
import io.micronaut.security.token.cookie.TokenCookieClearerLogoutHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * In the Turkish locale {@code "I".toLowerCase()} is a dotless {@code ı}, so the authentication modes must not depend
 * on the default locale.
 */
@ExtendWith(TurkishLocaleExtension.class)
class AuthenticationModeLocaleTest {

    @Test
    void toStringDoesNotDependOnTheDefaultLocale() {
        assertEquals("bearer", AuthenticationMode.BEARER.toString());
        assertEquals("cookie", AuthenticationMode.COOKIE.toString());
        assertEquals("idtoken", AuthenticationMode.IDTOKEN.toString());
        assertEquals("session", AuthenticationMode.SESSION.toString());
    }

    @Test
    void failureMessageDoesNotDependOnTheDefaultLocale() {
        assertEquals("User Disabled", new AuthenticationFailed(AuthenticationFailureReason.USER_DISABLED).getMessage().orElseThrow());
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
