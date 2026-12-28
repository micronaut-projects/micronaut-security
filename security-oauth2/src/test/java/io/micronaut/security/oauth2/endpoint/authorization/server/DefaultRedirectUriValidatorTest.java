package io.micronaut.security.oauth2.endpoint.authorization.server;

import io.micronaut.context.ApplicationContext;
import io.micronaut.security.oauth2.client.OauthApplication;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultRedirectUriValidatorTest {

    private static final String REDIRECT_URI = "https://client.example.com/cb";

    private final RedirectUriValidator validator = new DefaultRedirectUriValidator();

    @Test
    void registeredRedirectUriIsAccepted() {
        assertEquals(REDIRECT_URI, validator.resolve(application(REDIRECT_URI, "https://client.example.com/cb2"), REDIRECT_URI));
        assertEquals("https://client.example.com/cb2", validator.resolve(application(REDIRECT_URI, "https://client.example.com/cb2"), "https://client.example.com/cb2"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "https://client.example.com/c", "https://client.example.com/cb/", "https://client.example.com/cb?a=b",
        "https://client.example.com/cb#fragment", "https://CLIENT.example.com/cb", "HTTPS://client.example.com/cb", "http://client.example.com/cb",
        "https://client.example.com:443/cb", "https://client.example.com.attacker.example.com/cb", "https://attacker.example.com/?https://client.example.com/cb",
        "https://client.example.com@attacker.example.com/cb", "https://client.example.com/cb/../cb", " https://client.example.com/cb"})
    void anythingButAnExactMatchIsRejected(String redirectUri) {
        assertNull(validator.resolve(application(REDIRECT_URI), redirectUri));
    }

    @Test
    void omittedRedirectUriResolvesToTheOnlyRegisteredOne() {
        assertEquals(REDIRECT_URI, validator.resolve(application(REDIRECT_URI), null));
    }

    @Test
    void omittedRedirectUriIsRejectedUnlessExactlyOneIsRegistered() {
        assertNull(validator.resolve(application(REDIRECT_URI, "https://client.example.com/cb2"), null));
        assertNull(validator.resolve(application(), null));
    }

    @Test
    void defaultBeansAreRegistered() {
        try (ApplicationContext context = ApplicationContext.run()) {
            assertInstanceOf(DefaultRedirectUriValidator.class, context.getBean(RedirectUriValidator.class));
            assertInstanceOf(DefaultAuthorizationConsentHandler.class, context.getBean(AuthorizationConsentHandler.class));
            String code = context.getBean(AuthorizationCodeGenerator.class).generate();
            assertTrue(code.matches("[0-9a-f]{64}"));
        }
    }

    private static OauthApplication application(String... redirectUrls) {
        return new OauthApplication("Example", null, null, null, null, List.of(redirectUrls));
    }
}
