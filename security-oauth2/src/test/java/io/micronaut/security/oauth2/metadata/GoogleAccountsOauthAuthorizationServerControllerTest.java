package io.micronaut.security.oauth2.metadata;

import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.security.oauth2.client.ClientPassword;
import io.micronaut.security.oauth2.grants.GrantTypeHandler;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;


import static org.junit.jupiter.api.Assertions.*;


@Property(name = "micronaut.security.endpoints.oauth-authorization-server.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.endpoints.oauth-authorization-server.issuer", value = "https://accounts.google.com")
@Property(name = "micronaut.security.endpoints.keys.path", value = "/oauth2/v3/certs")
@Property(name = "micronaut.security.endpoints.oauth.path", value = "/token")
@Property(name = "spec.name", value = "GoogleAccountsOauthAuthorizationServerControllerTest")
@MicronautTest
class GoogleAccountsOauthAuthorizationServerControllerTest {

    @Test
    void oauthAuthorizationServerMetadata(@Client("/") HttpClient httpClient) {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpRequest<?> request = HttpRequest.GET("/.well-known/oauth-authorization-server");
        OauthAuthorizationServerMetadata metadata = assertDoesNotThrow(() -> client.retrieve(request, OauthAuthorizationServerMetadata.class));
        assertEquals("https://accounts.google.com", metadata.issuer());
//        assertEquals("https://accounts.google.com/o/oauth2/v2/auth", metadata.authorizationEndpoint());
//        assertEquals("https://oauth2.googleapis.com/device/code", metadata.deviceAuthorizationCode());
//        assertEquals("https://oauth2.googleapis.com/token", metadata.tokenEndpoint());
//        assertEquals("https://openidconnect.googleapis.com/v1/userinfo", metadata.userinfoEndpoint());
//        assertEquals("https://oauth2.googleapis.com/revoke", metadata.revocationEndpoint());
//        assertEquals("https://www.googleapis.com/oauth2/v3/certs", metadata.jwksUri());
//        assertEquals(List.of("code",
//            "token",
//            "id_token",
//            "code token",
//            "code id_token",
//            "token id_token",
//            "code token id_token",
//            "none"), metadata.responseTypesSupported());
//        assertEquals(List.of("public"), metadata.subjectTypesSupported());
//        assertEquals(List.of("RS256"), metadata.idTokenSigningAlgValuesSupported());
//        assertEquals(List.of("client_secret_post", "client_secret_basic"), metadata.tokenEndpointAuthMethodsSupported());
//        assertEquals(List.of("aud",
//            "email",
//            "email_verified",
//            "exp",
//            "family_name",
//            "given_name",
//            "iat",
//            "iss",
//            "name",
//            "picture",
//            "sub"), metadata.claimsSupported());
//
//        assertEquals(List.of("plain", "S256"), metadata.codeChallengeMethodsSupported());
//        assertEquals(List.of("authorization_code",
//            "refresh_token",
//            "urn:ietf:params:oauth:grant-type:device_code",
//            "urn:ietf:params:oauth:grant-type:jwt-bearer"), metadata.grantTypesSupported());
//        assertEquals("https://developers.google.com/identity/protocols/oauth2", metadata.serviceDocumentation());
//        assertEquals(List.of("query",
//            "fragment",
//            "form_post"), metadata.responseModesSupported());
//        assertTrue(metadata.authorizationResponseIssParameterSupported());
//        assertEquals("https://developers.google.com/terms/api-services-user-data-policy", metadata.opPolicyUri());
//        assertEquals("https://developers.google.com/terms", metadata.opTosUri());
    }

    @Requires(property = "spec.name", value = "GoogleAccountsOauthAuthorizationServerControllerTest")
    @Singleton
    @Named(DeviceCodeGrantTypeHandler.NAME)
    static class DeviceCodeGrantTypeHandler implements GrantTypeHandler {
        private static final String NAME = "urn:ietf:params:oauth:grant-type:device_code";

        @Override
        public HttpResponse<?> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword) {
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
        public HttpResponse<?> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword) {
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
        public HttpResponse<?> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword) {
            return HttpResponse.ok();
        }

        @Override
        public String getName() {
            return NAME;
        }
    }

}
