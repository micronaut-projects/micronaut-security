package io.micronaut.security.oauth2.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.BeanInstantiationException;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.security.oauth2.client.ClientPassword;
import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.security.oauth2.grants.GrantTypeHandler;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CodeChallengeMethodsSupportedTest {

    private static final String SPEC_NAME = "CodeChallengeMethodsSupportedTest";
    private static final String PROPERTY = "micronaut.security.endpoints.oauth.server.code-challenge-methods-supported";

    @Test
    void onlyS256IsPublishedByDefault() {
        assertEquals(List.of("S256"), codeChallengeMethodsSupported(Map.of()));
    }

    @Test
    void configuredMethodsArePublishedInTheConfiguredOrder() {
        assertEquals(List.of("S256", "plain"), codeChallengeMethodsSupported(Map.of(PROPERTY, List.of("S256", "plain"))));
    }

    @Test
    void anEmptyListOmitsTheField() {
        assertNull(codeChallengeMethodsSupported(Map.of(PROPERTY, List.of())));
    }

    @Test
    void anUnknownMethodFailsInsteadOfBeingPublished() {
        assertThrows(BeanInstantiationException.class, () -> codeChallengeMethodsSupported(Map.of(PROPERTY, List.of("S512"))));
    }

    @Test
    void nothingIsPublishedWithoutTheAuthorizationCodeGrant() {
        Map<String, Object> properties = Map.of("authorization-code-grant", StringUtils.FALSE);
        assertNull(codeChallengeMethodsSupported(properties));
    }

    private static List<String> codeChallengeMethodsSupported(Map<String, Object> extra) {
        Map<String, Object> properties = new HashMap<>(extra);
        properties.put("spec.name", SPEC_NAME);
        properties.put("micronaut.security.endpoints.oauth.server.enabled", StringUtils.TRUE);
        properties.put("micronaut.security.endpoints.oauth.server.issuer", "https://auth.example.com");
        try (ApplicationContext context = ApplicationContext.run(properties)) {
            return context.getBean(OauthAuthorizationServerMetadata.class).codeChallengeMethodsSupported();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Requires(property = "authorization-code-grant", notEquals = StringUtils.FALSE)
    @Singleton
    @Named("authorization_code")
    static class AuthorizationCodeGrantTypeHandler implements GrantTypeHandler {

        @Override
        public HttpResponse<?> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, ClientPassword clientPassword) {
            return HttpResponse.ok();
        }

        @Override
        public String getName() {
            return "authorization_code";
        }
    }
}
