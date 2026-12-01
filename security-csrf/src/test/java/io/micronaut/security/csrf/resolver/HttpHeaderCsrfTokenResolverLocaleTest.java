package io.micronaut.security.csrf.resolver;

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * In the Turkish locale {@code "I".toLowerCase()} is a dotless {@code ı}, so the lower-case header name must not
 * depend on the default locale.
 */
class HttpHeaderCsrfTokenResolverLocaleTest {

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
    void lowerCaseHeaderNameDoesNotDependOnTheDefaultLocale() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.csrf.header-name", "X-Request-ID"))) {
            HttpHeaderCsrfTokenResolver resolver = context.getBean(HttpHeaderCsrfTokenResolver.class);
            assertEquals(Optional.of("abcde"), resolver.resolveToken(requestWithLowerCaseHeader("x-request-id", "abcde")));
        }
    }

    /**
     * A request whose headers match names exactly, so only the lower-case fallback of the resolver finds the token.
     */
    private static HttpRequest<?> requestWithLowerCaseHeader(String name, String value) {
        HttpHeaders headers = proxy(HttpHeaders.class, (methodName, args) ->
            "get".equals(methodName) && args.length == 1 && name.equals(String.valueOf(args[0])) ? value : null);
        return proxy(HttpRequest.class, (methodName, args) -> "getHeaders".equals(methodName) ? headers : null);
    }

    private static <T> T proxy(Class<T> type, Answer answer) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
            (instance, method, args) -> answer.answer(method.getName(), args == null ? new Object[0] : args)));
    }

    @FunctionalInterface
    private interface Answer {
        Object answer(String methodName, Object[] args);
    }
}
