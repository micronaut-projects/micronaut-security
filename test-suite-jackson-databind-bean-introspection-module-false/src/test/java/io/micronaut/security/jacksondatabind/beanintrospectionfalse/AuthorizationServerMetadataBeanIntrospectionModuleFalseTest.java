package io.micronaut.security.jacksondatabind.beanintrospectionfalse;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadata;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataCustomizer;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

@Property(name = "jackson.bean-introspection-module", value = StringUtils.FALSE)
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.enabled", value = StringUtils.TRUE)
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.issuer", value = "https://as.example.com")
@Property(name = "micronaut.security.endpoints.authorization-server-metadata.scopes-supported", value = "")
@Property(name = "micronaut.security.endpoints.introspection.enabled", value = StringUtils.FALSE)
@Property(name = "micronaut.security.endpoints.keys.enabled", value = StringUtils.FALSE)
@Property(name = "spec.name", value = "AuthorizationServerMetadataBeanIntrospectionModuleFalseTest")
@MicronautTest
class AuthorizationServerMetadataBeanIntrospectionModuleFalseTest {

    @Test
    void emptyClaimsAreOmitted(@Client("/") HttpClient httpClient) {
        String json = httpClient.toBlocking().retrieve(HttpRequest.GET("/.well-known/oauth-authorization-server"));
        assertEquals("{\"issuer\":\"https://as.example.com\",\"require_pushed_authorization_requests\":true}", json);
    }

    @Requires(property = "spec.name", value = "AuthorizationServerMetadataBeanIntrospectionModuleFalseTest")
    @Singleton
    static class AdditionalClaimsCustomizer implements AuthorizationServerMetadataCustomizer<HttpRequest<?>> {
        @Override
        public void customize(AuthorizationServerMetadata.Builder builder, HttpRequest<?> request) {
            builder.additionalClaim("require_pushed_authorization_requests", true);
            builder.additionalClaim("empty", List.of());
        }
    }
}
