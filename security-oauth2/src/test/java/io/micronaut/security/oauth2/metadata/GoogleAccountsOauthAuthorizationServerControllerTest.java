package io.micronaut.security.oauth2.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.security.handlers.GrantTypeHandler;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


@Property(name = "micronaut.security.endpoints.oauth-authorization-server.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.endpoints.oauth-authorization-server.issuer", value = "https://accounts.google.com")
@Property(name = "spec.name", value = "GoogleAccountsOauthAuthorizationServerControllerTest")
@MicronautTest
class GoogleAccountsOauthAuthorizationServerControllerTest {

    @Test
    void oauthAuthorizationServerMetadata(@Client("/") HttpClient httpClient) {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpRequest<?> request = HttpRequest.GET("/.well-known/oauth-authorization-server");
        assertDoesNotThrow(() -> client.exchange(request));
    }

    @Requires(property = "spec.name", value = "GoogleAccountsOauthAuthorizationServerControllerTest")
    @Singleton
    @Named(DeviceCodeGrantTypeHandler.NAME)
    static class DeviceCodeGrantTypeHandler implements GrantTypeHandler {
        private static final String NAME = "urn:ietf:params:oauth:grant-type:device_code";

        @Override
        public HttpResponse<?> handle(HttpRequest<?> request, Map<String, Object> body) {
            return HttpResponse.ok();
        }

        @Override
        public String getName() {
            return NAME;
        }
    }

    @Requires(property = "spec.name", value = "GoogleAccountsOauthAuthorizationServerControllerTest")
    @Singleton
    @Named(JwtBearerGrantTypeHandler.NAME)
    static class JwtBearerGrantTypeHandler implements GrantTypeHandler {
        private static final String NAME = "urn:ietf:params:oauth:grant-type:jwt-bearer";

        @Override
        public HttpResponse<?> handle(HttpRequest<?> request, Map<String, Object> body) {
            return HttpResponse.ok();
        }

        @Override
        public String getName() {
            return NAME;
        }
    }


    @Requires(property = "spec.name", value = "GoogleAccountsOauthAuthorizationServerControllerTest")
    @Singleton
    @Named(AuthorizationCodeGrantTypeHandler.NAME)
    static class AuthorizationCodeGrantTypeHandler implements GrantTypeHandler {
        private static final String NAME = "authorization_code";

        @Override
        public HttpResponse<?> handle(HttpRequest<?> request, Map<String, Object> body) {
            return HttpResponse.ok();
        }

        @Override
        public String getName() {
            return NAME;
        }
    }

}
