package io.micronaut.security.oauth2.metadata;

import io.micronaut.context.annotation.Factory;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.util.StringUtils;
import io.micronaut.security.handlers.ReactiveGrantTypeHandler;
import jakarta.inject.Singleton;

import java.util.List;
import java.util.Map;

@Factory
@Internal
final class OauthAuthorizationServerMetadataFactory {

    @Singleton
    OauthAuthorizationServerMetadata authorizationServerMetadata(Map<String, ReactiveGrantTypeHandler> handlers,
                                                                 OauthAuthorizationServerControllerConfiguration oauthAuthorizationServerControllerConfiguration) {
        OauthAuthorizationServerMetadata.Builder builder = OauthAuthorizationServerMetadata.builder();
        if (StringUtils.hasText(oauthAuthorizationServerControllerConfiguration.getIssuer())) {
            builder.issuer(oauthAuthorizationServerControllerConfiguration.getIssuer());
        }
        //TODO remove
        builder.responseTypesSupported(List.of("code"));

        return builder.build();
    }
}
