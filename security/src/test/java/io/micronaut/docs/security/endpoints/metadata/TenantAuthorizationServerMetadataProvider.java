package io.micronaut.docs.security.endpoints.metadata;

import io.micronaut.context.BeanProvider;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.context.ServerContextPathProvider;
import io.micronaut.http.server.HttpServerConfiguration;
import io.micronaut.http.server.util.HttpHostResolver;
import io.micronaut.security.endpoints.OauthController;
import io.micronaut.security.endpoints.OauthControllerConfiguration;
import io.micronaut.security.endpoints.introspection.IntrospectionConfiguration;
import io.micronaut.security.endpoints.introspection.IntrospectionController;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataConfiguration;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataCustomizer;
import io.micronaut.security.endpoints.metadata.DefaultAuthorizationServerMetadataProvider;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.List;
import java.util.Map;

@Requires(property = "spec.name", value = "TenantAuthorizationServerMetadataProviderTest")
//tag::clazz[]
@Replaces(DefaultAuthorizationServerMetadataProvider.class) // <1>
@Singleton
class TenantAuthorizationServerMetadataProvider extends DefaultAuthorizationServerMetadataProvider {

    private static final String ROOT_ISSUER = "https://as.example.com";
    private static final Map<String, String> TENANT_ISSUERS = Map.of( // <2>
        "/tenant1", "https://as.example.com/tenant1",
        "/tenant2", "https://as.example.com/tenant2"
    );

    TenantAuthorizationServerMetadataProvider(AuthorizationServerMetadataConfiguration configuration,
                                              HttpHostResolver httpHostResolver,
                                              ServerContextPathProvider serverContextPathProvider,
                                              BeanProvider<OauthController> oauthController,
                                              BeanProvider<OauthControllerConfiguration> oauthControllerConfiguration,
                                              BeanProvider<IntrospectionController> introspectionController,
                                              BeanProvider<IntrospectionConfiguration> introspectionConfiguration,
                                              List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> customizers,
                                              HttpServerConfiguration.@Nullable HostResolutionConfiguration hostResolutionConfiguration) {
        super(configuration, httpHostResolver, serverContextPathProvider, oauthController, oauthControllerConfiguration,
            introspectionController, introspectionConfiguration, customizers, hostResolutionConfiguration);
    }

    @Override
    @NonNull
    protected String issuer(@NonNull HttpRequest<?> request) {
        String pathComponent = request.getPath().substring(AuthorizationServerMetadataConfiguration.PATH.length());
        return TENANT_ISSUERS.getOrDefault(pathComponent, ROOT_ISSUER); // <3>
    }

    @Override
    protected boolean acceptsNonConfiguredIssuer(@NonNull URI issuer) {
        return ROOT_ISSUER.equals(issuer.toString()) || TENANT_ISSUERS.containsValue(issuer.toString()); // <4>
    }
}
//end::clazz[]
