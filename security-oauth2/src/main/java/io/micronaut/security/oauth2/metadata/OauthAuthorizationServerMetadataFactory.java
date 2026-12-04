package io.micronaut.security.oauth2.metadata;

import io.micronaut.context.annotation.Factory;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.core.util.StringUtils;
import io.micronaut.security.endpoints.OauthControllerConfiguration;
import io.micronaut.security.oauth2.grants.ReactiveGrantTypeHandler;
import jakarta.inject.Singleton;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Factory
@Internal
final class OauthAuthorizationServerMetadataFactory {

    @Singleton
    OauthAuthorizationServerMetadata authorizationServerMetadata(Map<String, ReactiveGrantTypeHandler> handlers,
                                                                 OauthControllerConfiguration oauthControllerConfiguration,
                                                                 OauthAuthorizationServerControllerConfiguration oauthAuthorizationServerControllerConfiguration) {
        OauthAuthorizationServerMetadata.Builder builder = OauthAuthorizationServerMetadata.builder();
        String issuer = oauthAuthorizationServerControllerConfiguration.getIssuer();
        if (StringUtils.hasText(issuer)) {
            builder.issuer(issuer);
            if (oauthControllerConfiguration.isEnabled() && StringUtils.hasText(oauthControllerConfiguration.getPath())) {
                builder.tokenEndpoint(issuer + oauthControllerConfiguration.getPath());
            }
        }
        List<String> grantTypesSupported = new ArrayList<>(handlers.keySet());
        if (CollectionUtils.isNotEmpty(grantTypesSupported)) {
            builder.grantTypesSupported(grantTypesSupported);
        }

        //TODO remove
        builder.responseTypesSupported(List.of("code"));

        return builder.build();
    }
}
