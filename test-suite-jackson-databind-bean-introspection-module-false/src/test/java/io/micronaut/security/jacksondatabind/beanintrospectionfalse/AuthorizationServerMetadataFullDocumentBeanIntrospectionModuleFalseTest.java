package io.micronaut.security.jacksondatabind.beanintrospectionfalse;

import io.micronaut.context.annotation.Property;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.json.JsonMapper;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Every standard claim keeps its RFC 8414 name when the document is serialized by Jackson databind without bean introspection.
 */
@Property(name = "jackson.bean-introspection-module", value = StringUtils.FALSE)
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.issuer", value = "https://as.example.com")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.authorization-endpoint", value = "/authorize")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.token-endpoint", value = "/token")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.jwks-uri", value = "https://keys.example.com/jwks.json")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.registration-endpoint", value = "/register")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.scopes-supported", value = "openid,profile")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.response-types-supported", value = "code")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.response-modes-supported", value = "query,fragment")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.grant-types-supported", value = "authorization_code,refresh_token")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.token-endpoint-auth-methods-supported", value = "client_secret_basic")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.token-endpoint-auth-signing-alg-values-supported", value = "RS256")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.service-documentation", value = "https://as.example.com/docs")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.ui-locales-supported", value = "en-US")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.op-policy-uri", value = "https://as.example.com/policy")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.op-tos-uri", value = "https://as.example.com/tos")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.revocation-endpoint", value = "/revoke")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.revocation-endpoint-auth-methods-supported", value = "client_secret_basic")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.revocation-endpoint-auth-signing-alg-values-supported", value = "RS256")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.introspection-endpoint", value = "/introspect")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.introspection-endpoint-auth-methods-supported", value = "client_secret_basic")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.introspection-endpoint-auth-signing-alg-values-supported", value = "ES256")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.code-challenge-methods-supported", value = "S256")
@MicronautTest
class AuthorizationServerMetadataFullDocumentBeanIntrospectionModuleFalseTest {

    @Test
    void everyClaimIsSerializedWithItsRfcName(@Client("/") HttpClient httpClient, JsonMapper jsonMapper) throws IOException {
        String json = httpClient.toBlocking().retrieve(HttpRequest.GET("/.well-known/oauth-authorization-server"));
        String expected = """
            {
              "issuer": "https://as.example.com",
              "authorization_endpoint": "https://as.example.com/authorize",
              "token_endpoint": "https://as.example.com/token",
              "jwks_uri": "https://keys.example.com/jwks.json",
              "registration_endpoint": "https://as.example.com/register",
              "scopes_supported": ["openid", "profile"],
              "response_types_supported": ["code"],
              "response_modes_supported": ["query", "fragment"],
              "grant_types_supported": ["authorization_code", "refresh_token"],
              "token_endpoint_auth_methods_supported": ["client_secret_basic"],
              "token_endpoint_auth_signing_alg_values_supported": ["RS256"],
              "service_documentation": "https://as.example.com/docs",
              "ui_locales_supported": ["en-US"],
              "op_policy_uri": "https://as.example.com/policy",
              "op_tos_uri": "https://as.example.com/tos",
              "revocation_endpoint": "https://as.example.com/revoke",
              "revocation_endpoint_auth_methods_supported": ["client_secret_basic"],
              "revocation_endpoint_auth_signing_alg_values_supported": ["RS256"],
              "introspection_endpoint": "https://as.example.com/introspect",
              "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
              "introspection_endpoint_auth_signing_alg_values_supported": ["ES256"],
              "code_challenge_methods_supported": ["S256"]
            }""";
        assertEquals(jsonMapper.readValue(expected, Map.class), jsonMapper.readValue(json, Map.class));
    }
}
