package io.micronaut.security.oauth2.client;

import io.micronaut.context.ApplicationContext;
import io.micronaut.core.beans.BeanIntrospection;
import io.micronaut.validation.validator.Validator;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OauthApplicationTest {

    private static final String NAME = "Example";
    private static final String ICON_URL = "https://client.example.com/icon.png";
    private static final String HOMEPAGE_URL = "https://client.example.com";
    private static final String DESCRIPTION = "An example application";
    private static final String PRIVACY_POLICY_URL = "https://client.example.com/privacy";
    private static final String REDIRECT_URL = "https://client.example.com/callback";

    @Test
    void isIntrospected() {
        BeanIntrospection<OauthApplication> introspection = assertDoesNotThrow(() -> BeanIntrospection.getIntrospection(OauthApplication.class));

        assertEquals(6, introspection.getBeanProperties().size());
        for (String property : List.of("name", "iconUrl", "homepageUrl", "description", "privacyPolicyUrl", "redirectUrls")) {
            assertTrue(introspection.getProperty(property).isPresent(), property);
        }
    }

    @Test
    void exposesTheRegistrationInformation() {
        OauthApplication application = application(NAME, List.of(REDIRECT_URL));

        assertEquals(NAME, application.name());
        assertEquals(ICON_URL, application.iconUrl());
        assertEquals(HOMEPAGE_URL, application.homepageUrl());
        assertEquals(DESCRIPTION, application.description());
        assertEquals(PRIVACY_POLICY_URL, application.privacyPolicyUrl());
        assertEquals(List.of(REDIRECT_URL), application.redirectUrls());
    }

    @Test
    void optionalInformationMayBeNull() {
        OauthApplication application = new OauthApplication(NAME, null, null, null, null, null);

        assertNull(application.iconUrl());
        assertNull(application.homepageUrl());
        assertNull(application.description());
        assertNull(application.privacyPolicyUrl());
        assertEquals(List.of(), application.redirectUrls());
    }

    @Test
    void redirectUrlsAreCopiedAndUnmodifiable() {
        List<String> redirectUrls = new ArrayList<>(List.of(REDIRECT_URL));
        OauthApplication application = application(NAME, redirectUrls);
        redirectUrls.add("https://attacker.example.com/callback");

        assertEquals(List.of(REDIRECT_URL), application.redirectUrls());
        List<String> exposed = application.redirectUrls();
        assertThrows(UnsupportedOperationException.class, () -> exposed.add("https://attacker.example.com/callback"));
    }

    @Test
    void nameAndRedirectUrlsAreValidated() {
        try (ApplicationContext context = ApplicationContext.run()) {
            Validator validator = context.getBean(Validator.class);

            assertTrue(validator.validate(application(NAME, List.of(REDIRECT_URL))).isEmpty());
            assertTrue(validator.validate(application(NAME, List.of())).isEmpty());
            assertFalse(validator.validate(application("", List.of(REDIRECT_URL))).isEmpty());
            assertFalse(validator.validate(application(null, List.of(REDIRECT_URL))).isEmpty());
            assertFalse(validator.validate(application(NAME, List.of(""))).isEmpty());
        }
    }

    private static OauthApplication application(String name, List<String> redirectUrls) {
        return new OauthApplication(name, ICON_URL, HOMEPAGE_URL, DESCRIPTION, PRIVACY_POLICY_URL, redirectUrls);
    }
}
