package io.micronaut.docs.security.endpoints.metadata;

import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadata;
import io.micronaut.security.endpoints.metadata.AuthorizationServerMetadataCustomizer;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;

@Requires(property = "spec.name", value = "PushedAuthorizationRequestMetadataCustomizerTest")
//tag::clazz[]
@Singleton
class PushedAuthorizationRequestMetadataCustomizer implements AuthorizationServerMetadataCustomizer<HttpRequest<?>> {

    @Override
    public void customize(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull HttpRequest<?> request) {
        builder.additionalClaim("pushed_authorization_request_endpoint", builder.getIssuer() + "/par"); // <1>
        builder.additionalClaim("require_pushed_authorization_requests", true);
    }
}
//end::clazz[]
