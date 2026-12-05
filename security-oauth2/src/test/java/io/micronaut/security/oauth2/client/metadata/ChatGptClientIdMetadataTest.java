package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Header;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The client metadata document ChatGPT publishes at {@code https://chatgpt.com/oauth/BpZIpxL-aggt/client.json}, served
 * by the embedded server. {@code chatgpt.com} resolves to loopback, and the document is fetched over HTTP on the port of
 * the embedded server, so its {@code client_id} is the URL it is served at. The other properties are as published.
 */
@Property(name = "spec.name", value = "ChatGptClientIdMetadataTest")
@Property(name = "micronaut.security.oauth2.client-metadata.allow-http", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-custom-ports", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-loopback", value = StringUtils.TRUE)
@Property(name = "micronaut.server.host", value = "localhost")
@Property(name = "test.loopback-server", value = "127.0.0.1,::1")
@MicronautTest
class ChatGptClientIdMetadataTest {

    private static final String HOST = "chatgpt.com";
    private static final String PATH = "/oauth/BpZIpxL-aggt/client.json";
    private static final String JSON = """
        {"client_id":"%s",
        "client_uri":"https://chatgpt.com/",
        "redirect_uris":["https://chatgpt.com/connector/oauth/BpZIpxL-aggt"],
        "token_endpoint_auth_method":"private_key_jwt",
        "token_endpoint_auth_methods_supported":["none","private_key_jwt"],
        "grant_types":["authorization_code","refresh_token"],
        "response_types":["code"],
        "client_name":"ChatGPT",
        "logo_uri":"https://persistent.oaistatic.com/sonic/misc/openai-logo.png",
        "token_endpoint_auth_signing_alg":"RS256",
        "jwks_uri":"https://chatgpt.com/oauth/jwks.json"}
        """;

    @Test
    void readsTheChatGptClientMetadataDocument(EmbeddedServer server, ClientMetadataHttpClient clientMetadataHttpClient) {
        String clientId = "http://" + HOST + ":" + server.getPort() + PATH;

        ClientMetadata clientMetadata = clientMetadataHttpClient.clientMetadata(clientId);

        assertEquals(clientId, clientMetadata.clientId());
        assertEquals("https://chatgpt.com/", clientMetadata.clientUri());
        assertEquals(List.of("https://chatgpt.com/connector/oauth/BpZIpxL-aggt"), clientMetadata.redirectUris());
        assertEquals("private_key_jwt", clientMetadata.tokenEndpointAuthMethod());
        assertEquals(List.of("none", "private_key_jwt"), clientMetadata.tokenEndpointAuthMethodsSupported());
        assertEquals(List.of("authorization_code", "refresh_token"), clientMetadata.grantTypes());
        assertEquals(List.of("code"), clientMetadata.responseTypes());
        assertEquals("ChatGPT", clientMetadata.clientName());
        assertEquals("https://persistent.oaistatic.com/sonic/misc/openai-logo.png", clientMetadata.logoUri());
        assertEquals("RS256", clientMetadata.tokenEndpointAuthSigningAlg());
        assertEquals("https://chatgpt.com/oauth/jwks.json", clientMetadata.jwksUri());
    }

    @Requires(property = "spec.name", value = "ChatGptClientIdMetadataTest")
    @Controller
    static class ChatGptController {

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = PATH, produces = MediaType.APPLICATION_JSON)
        String clientMetadata(@Header String host) {
            return JSON.formatted("http://" + host + PATH);
        }
    }

    /**
     * Resolves {@code chatgpt.com} to loopback, and no other host, so the test never reaches the network.
     */
    @Requires(property = "spec.name", value = "ChatGptClientIdMetadataTest")
    @Replaces(DefaultHostLookup.class)
    @Singleton
    static class LoopbackHostLookup implements HostLookup {

        @Override
        public List<InetAddress> lookup(String host) throws UnknownHostException {
            if (HOST.equals(host)) {
                return List.of(InetAddress.ofLiteral("127.0.0.1"));
            }
            throw new UnknownHostException(host);
        }
    }
}
