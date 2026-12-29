package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.runtime.server.EmbeddedServer;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.util.List;
import java.util.Map;

class AuthorizationServerMetadataCustomizerTest {

    private static final String SPEC_NAME = "AuthorizationServerMetadataCustomizerTest";
    private static final String PREFIX = AuthorizationServerMetadataConfiguration.PREFIX;

    @Test
    void customizersAddClaimsInOrderAfterConfiguration() throws Exception {
        Map<String, Object> properties = Map.of(
            "spec.name", SPEC_NAME,
            PREFIX + ".enabled", true,
            PREFIX + ".issuer", "https://as.example.com",
            PREFIX + ".scopes-supported", "openid",
            "micronaut.security.endpoints.introspection.enabled", false
        );
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, properties);
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            String json = httpClient.toBlocking().retrieve(HttpRequest.GET(AuthorizationServerMetadataConfiguration.PATH));
            String expected = """
                {
                  "issuer": "https://as.example.com",
                  "scopes_supported": ["openid", "profile"],
                  "pushed_authorization_request_endpoint": "https://as.example.com/par",
                  "signed_metadata": "eyJhbGciOiJub25lIn0.eyJpc3MiOiJodHRwczovL2FzLmV4YW1wbGUuY29tIn0.",
                  "applied": "first,second"
                }""";
            JSONAssert.assertEquals(expected, json, true);
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class SecondCustomizer implements AuthorizationServerMetadataCustomizer<HttpRequest<?>> {
        @Override
        public void customize(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull HttpRequest<?> request) {
            builder.additionalClaim("applied", builder.getAdditionalClaims().get("applied") + ",second");
            builder.additionalClaim("signed_metadata", "eyJhbGciOiJub25lIn0.eyJpc3MiOiJodHRwczovL2FzLmV4YW1wbGUuY29tIn0.");
        }

        @Override
        public int getOrder() {
            return 10;
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class FirstCustomizer implements AuthorizationServerMetadataCustomizer<HttpRequest<?>> {
        @Override
        public void customize(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull HttpRequest<?> request) {
            builder.additionalClaim("applied", "first");
            builder.additionalClaim("pushed_authorization_request_endpoint", builder.getIssuer() + "/par");
            builder.scopesSupported(List.of(builder.getScopesSupported().get(0), "profile"));
        }

        @Override
        public int getOrder() {
            return -10;
        }
    }
}
