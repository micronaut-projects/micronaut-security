package io.micronaut.security.oauth2.proxy;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.BlockingHttpClient;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataConfiguration;
import io.micronaut.security.rules.SecurityRule;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * When both the well-known proxy and the local Authorization Server Metadata endpoint are enabled,
 * the proxy answers {@value AuthorizationServerMetadataConfiguration#PATH} and the local endpoint only answers paths with a path component.
 */
class WellKnownProxyFilterAndAuthorizationServerMetadataTest {

    private static final String UPSTREAM_BODY = "{\"issuer\":\"https://upstream.example.com\"}";

    @Test
    void proxyAnswersTheRootWellKnownPath() throws Exception {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class,
                Map.of("spec.name", "WellKnownProxyFilterAndAuthorizationServerMetadataTestAuthServer"));
             EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of(
                 "micronaut.security.oauth2.clients.authserver.client-id", "test-client-id",
                 "micronaut.security.oauth2.clients.authserver.client-secret", "test-fixture-not-a-secret",
                 "micronaut.security.oauth2.clients.authserver.proxy-well-known-oauth-authorization-server", StringUtils.TRUE,
                 "micronaut.security.oauth2.clients.authserver.openid.issuer", authServer.getURL().toString(),
                 AuthorizationServerMetadataConfiguration.PROPERTY_ENABLED, StringUtils.TRUE,
                 AuthorizationServerMetadataConfiguration.PREFIX + ".issuer", "https://app.example.com/tenant1"));
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            assertTrue(server.getApplicationContext().containsBean(WellKnownProxyFilter.class));
            BlockingHttpClient client = httpClient.toBlocking();

            String proxied = client.retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH));
            JSONAssert.assertEquals(UPSTREAM_BODY, proxied, true);

            String local = client.retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH + "/tenant1"));
            JSONAssert.assertEquals("{\"issuer\":\"https://app.example.com/tenant1\"}", local, false);
        }
    }

    /**
     * With a root issuer, the local endpoint must not serve a second document beside the proxy through a trailing slash.
     * The proxy forwards only GET, so HEAD is still answered locally; whether the proxy should also own HEAD is an open decision.
     */
    @Test
    void localRootIssuerIsNotServedThroughATrailingSlash() {
        try (EmbeddedServer authServer = ApplicationContext.run(EmbeddedServer.class,
                Map.of("spec.name", "WellKnownProxyFilterAndAuthorizationServerMetadataTestAuthServer"));
             EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of(
                 "micronaut.security.oauth2.clients.authserver.client-id", "test-client-id",
                 "micronaut.security.oauth2.clients.authserver.client-secret", "test-fixture-not-a-secret",
                 "micronaut.security.oauth2.clients.authserver.proxy-well-known-oauth-authorization-server", StringUtils.TRUE,
                 "micronaut.security.oauth2.clients.authserver.openid.issuer", authServer.getURL().toString(),
                 AuthorizationServerMetadataConfiguration.PROPERTY_ENABLED, StringUtils.TRUE,
                 AuthorizationServerMetadataConfiguration.PREFIX + ".issuer", "https://app.example.com"));
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            BlockingHttpClient client = httpClient.toBlocking();
            for (String path : List.of(AuthorizationServerMetadataConfiguration.PATH + "/", AuthorizationServerMetadataConfiguration.PATH + "//")) {
                HttpClientResponseException ex = assertThrows(HttpClientResponseException.class, () -> client.exchange(HttpRequest.GET(path)));
                assertEquals(HttpStatus.NOT_FOUND, ex.getStatus());
            }
            assertEquals(HttpStatus.OK, client.exchange(HttpRequest.HEAD(AuthorizationServerMetadataConfiguration.PATH)).getStatus());
        }
    }

    @Requires(property = "spec.name", value = "WellKnownProxyFilterAndAuthorizationServerMetadataTestAuthServer")
    @Controller
    @Secured(SecurityRule.IS_ANONYMOUS)
    static class AuthServerController {
        @Get("/.well-known/oauth-authorization-server")
        HttpResponse<String> metadata() {
            return HttpResponse.ok(UPSTREAM_BODY).contentType(MediaType.APPLICATION_JSON_TYPE);
        }
    }
}
