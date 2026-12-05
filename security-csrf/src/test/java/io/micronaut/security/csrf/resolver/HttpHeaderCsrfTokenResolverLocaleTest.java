package io.micronaut.security.csrf.resolver;

import io.micronaut.context.ApplicationContext;
import io.micronaut.core.convert.ArgumentConversionContext;
import io.micronaut.core.convert.ConversionService;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpRequestWrapper;
import io.micronaut.security.csrf.CsrfConfiguration;
import io.micronaut.security.testutils.TurkishLocaleExtension;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * In the Turkish locale {@code "I".toLowerCase()} is a dotless {@code ı}, so the lower-case header name must not
 * depend on the default locale.
 *
 * <p>Micronaut's {@link HttpHeaders} look up names case-insensitively, so a real request never reaches the lower-case
 * fallback of the resolver. These tests use case-sensitive headers to reach it.</p>
 */
@ExtendWith(TurkishLocaleExtension.class)
@ResourceLock(Resources.LOCALE)
class HttpHeaderCsrfTokenResolverLocaleTest {

    private static final String HEADER_NAME = "X-Request-ID";

    @Test
    void headerWithTheConfiguredNameIsResolved() {
        assertEquals(Optional.of("abcde"), resolveToken(HEADER_NAME, "abcde"));
    }

    @Test
    void lowerCaseHeaderNameDoesNotDependOnTheDefaultLocale() {
        assertEquals(Optional.of("abcde"), resolveToken("x-request-id", "abcde"));
    }

    @Test
    void headerWithAnotherCaseIsNotResolved() {
        assertEquals(Optional.empty(), resolveToken("X-REQUEST-ID", "abcde"));
    }

    private static Optional<String> resolveToken(String sentHeaderName, String value) {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.csrf.header-name", HEADER_NAME))) {
            HttpHeaderCsrfTokenResolver resolver = new HttpHeaderCsrfTokenResolver(context.getBean(CsrfConfiguration.class));
            return resolver.resolveToken(requestWithHeader(sentHeaderName, value));
        }
    }

    private static HttpRequest<?> requestWithHeader(String name, String value) {
        HttpHeaders headers = new CaseSensitiveHttpHeaders(Map.of(name, List.of(value)));
        return new HttpRequestWrapper<>(HttpRequest.GET("/")) {
            @Override
            public HttpHeaders getHeaders() {
                return headers;
            }
        };
    }

    /**
     * Headers whose names match exactly, unlike Micronaut's case-insensitive {@link HttpHeaders}.
     */
    private record CaseSensitiveHttpHeaders(Map<String, List<String>> headers) implements HttpHeaders {

        @Override
        public List<String> getAll(CharSequence name) {
            return headers.getOrDefault(name.toString(), List.of());
        }

        @Override
        public String get(CharSequence name) {
            List<String> values = getAll(name);
            return values.isEmpty() ? null : values.get(0);
        }

        @Override
        public Set<String> names() {
            return headers.keySet();
        }

        @Override
        public Collection<List<String>> values() {
            return headers.values();
        }

        @Override
        public <T> Optional<T> get(CharSequence name, ArgumentConversionContext<T> conversionContext) {
            String value = get(name);
            return value == null ? Optional.empty() : ConversionService.SHARED.convert(value, conversionContext);
        }
    }
}
