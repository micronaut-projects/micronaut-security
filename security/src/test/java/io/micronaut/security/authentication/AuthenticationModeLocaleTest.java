package io.micronaut.security.authentication;

import io.micronaut.context.ApplicationContext;
import io.micronaut.security.testutils.TurkishLocaleExtension;
import io.micronaut.security.token.cookie.CookieTokenReader;
import io.micronaut.security.token.cookie.TokenCookieClearerLogoutHandler;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * In the Turkish locale {@code "I".toLowerCase()} is a dotless {@code ı}, so the authentication modes must not depend
 * on the default locale.
 */
@ExtendWith(TurkishLocaleExtension.class)
@ResourceLock(Resources.LOCALE)
class AuthenticationModeLocaleTest {

    @ParameterizedTest
    @CsvSource({
        "BEARER, bearer",
        "COOKIE, cookie",
        "IDTOKEN, idtoken",
        "SESSION, session"
    })
    void toStringDoesNotDependOnTheDefaultLocale(AuthenticationMode mode, String expected) {
        assertEquals(expected, mode.toString());
    }

    @ParameterizedTest
    @CsvSource({
        "USER_NOT_FOUND, User Not Found",
        "CREDENTIALS_DO_NOT_MATCH, Credentials Do Not Match",
        "USER_DISABLED, User Disabled",
        "ACCOUNT_EXPIRED, Account Expired",
        "ACCOUNT_LOCKED, Account Locked",
        "PASSWORD_EXPIRED, Password Expired",
        "UNKNOWN, Unknown",
        "CUSTOM, Custom"
    })
    void failureMessageDoesNotDependOnTheDefaultLocale(AuthenticationFailureReason reason, String expectedMessage) {
        assertEquals(expectedMessage, new AuthenticationFailed(reason).getMessage().orElseThrow());
    }

    /**
     * {@code COOKIE} and {@code IDTOKEN} both contain an {@code I}, so both rows fail when the modes are lower-cased with
     * the default locale. {@code bearer} is a control: it must not enable the cookie beans.
     */
    @ParameterizedTest
    @CsvSource({
        "idtoken, true",
        "cookie, true",
        "bearer, false"
    })
    void cookieBasedBeansFollowTheAuthenticationModeInTheTurkishLocale(String mode, boolean registered) {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.authentication", mode))) {
            assertEquals(registered, context.containsBean(CookieTokenReader.class));
            assertEquals(registered, context.containsBean(TokenCookieClearerLogoutHandler.class));
        }
    }
}
