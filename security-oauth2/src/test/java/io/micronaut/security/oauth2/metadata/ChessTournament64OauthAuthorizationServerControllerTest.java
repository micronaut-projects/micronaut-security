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
import io.micronaut.security.oauth2.client.OauthApplication;
import io.micronaut.security.oauth2.client.OauthApplicationProvider;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeDetails;
import io.micronaut.security.oauth2.endpoint.authorization.server.AuthorizationCodeStore;
import io.micronaut.security.oauth2.grants.GrantTypeHandler;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Property(name = "micronaut.security.endpoints.oauth.token.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.endpoints.oauth.token.auth-methods-supported[0]", value = "none")
@Property(name = "micronaut.security.endpoints.oauth.server.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.endpoints.oauth.server.issuer", value = "https://app.chesstournament64.com")
@Property(name = "micronaut.security.endpoints.oauth.server.scopes-supported[0]", value = "mcp")
@Property(name = "spec.name", value = "ChessTournament64OauthAuthorizationServerControllerTest")
@MicronautTest
class ChessTournament64OauthAuthorizationServerControllerTest {

    @Test
    void oauthAuthorizationServerMetadata(@Client("/") HttpClient httpClient) {
        BlockingHttpClient client = httpClient.toBlocking();
        HttpRequest<?> request = HttpRequest.GET("/.well-known/oauth-authorization-server");
        OauthAuthorizationServerMetadata metadata = assertDoesNotThrow(() -> client.retrieve(request, OauthAuthorizationServerMetadata.class));
        assertEquals("https://app.chesstournament64.com", metadata.issuer());
        assertEquals("https://app.chesstournament64.com/oauth/authorize", metadata.authorizationEndpoint());
        assertEquals(List.of("authorization_code"), metadata.grantTypesSupported());
        assertEquals(List.of("none"), metadata.tokenEndpointAuthMethodsSupported());
        assertEquals(List.of("mcp"), metadata.scopesSupported());
//            "client_id_metadata_document_supported":true,
        assertEquals("https://app.chesstournament64.com/oauth/token", metadata.tokenEndpoint());
        //assertTrue(metadata.authorizationResponseIssParameterSupported());
        assertEquals(List.of("code"), metadata.responseTypesSupported());
        assertEquals(List.of("S256"), metadata.codeChallengeMethodsSupported());
    }

    @Requires(property = "spec.name", value = "ChessTournament64OauthAuthorizationServerControllerTest")
    @Singleton
    @Named(AuthorizationCodeGrantTypeHandler.NAME)
    static class AuthorizationCodeGrantTypeHandler implements GrantTypeHandler {
        private static final String NAME = "authorization_code";

        @Override
        public HttpResponse<?> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, ClientPassword clientPassword) {
            return HttpResponse.ok();
        }

        @Override
        public String getName() {
            return NAME;
        }
    }

    /**
     * The authorization endpoint is only exposed, and published in the metadata, if the application provides an
     * {@link OauthApplicationProvider} and an {@link AuthorizationCodeStore}.
     */
    @Requires(property = "spec.name", value = "ChessTournament64OauthAuthorizationServerControllerTest")
    @Singleton
    static class NoOauthApplicationProvider implements OauthApplicationProvider {

        @Override
        public OauthApplication findByClientId(String clientId) {
            return null;
        }
    }

    @Requires(property = "spec.name", value = "ChessTournament64OauthAuthorizationServerControllerTest")
    @Singleton
    static class NoAuthorizationCodeStore implements AuthorizationCodeStore {

        @Override
        public void save(String code, AuthorizationCodeDetails details) {
            // the test does not issue authorization codes
        }

        @Override
        public AuthorizationCodeDetails consume(String code) {
            return null;
        }
    }
}
