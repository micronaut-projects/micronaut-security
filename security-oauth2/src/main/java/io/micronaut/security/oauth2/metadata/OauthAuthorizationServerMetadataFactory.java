/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.security.oauth2.metadata;

import io.micronaut.context.annotation.Factory;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.core.util.StringUtils;
import io.micronaut.security.oauth2.endpoint.authorization.AuthorizationController;
import io.micronaut.security.oauth2.endpoint.authorization.AuthorizationControllerConfiguration;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.CodeChallengeVerifier;
import io.micronaut.security.oauth2.endpoint.authorization.request.ResponseType;
import io.micronaut.security.oauth2.endpoint.token.TokenControllerConfiguration;
import io.micronaut.security.oauth2.grants.GrantType;
import io.micronaut.security.oauth2.grants.ReactiveGrantTypeHandler;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

@Factory
@Internal
final class OauthAuthorizationServerMetadataFactory {

    @Singleton
    OauthAuthorizationServerMetadata authorizationServerMetadata(Map<String, ReactiveGrantTypeHandler> handlers,
                                                                 AuthorizationControllerConfiguration authorizationControllerConfiguration,
                                                                 TokenControllerConfiguration tokenControllerConfiguration,
                                                                 OauthAuthorizationServerControllerConfiguration oauthAuthorizationServerControllerConfiguration,
                                                                 CodeChallengeVerifier codeChallengeVerifier,
                                                                 @Nullable AuthorizationController authorizationController) {
        Set<String> grantTypes = handlers.values().stream().map(ReactiveGrantTypeHandler::getGrantType).collect(Collectors.toSet());
        OauthAuthorizationServerMetadata.Builder builder = OauthAuthorizationServerMetadata.builder();
        String issuer = oauthAuthorizationServerControllerConfiguration.getIssuer();
        if (StringUtils.hasText(issuer)) {
            builder.issuer(issuer);
            if (tokenControllerConfiguration.isEnabled()) {
                if (StringUtils.hasText(tokenControllerConfiguration.getPath())) {
                    builder.tokenEndpoint(issuer + tokenControllerConfiguration.getPath());
                }
                if (CollectionUtils.isNotEmpty(tokenControllerConfiguration.getAuthMethodsSupported())) {
                    builder.tokenEndpointAuthMethodsSupported(tokenControllerConfiguration.getAuthMethodsSupported());
                }
            }
            // the authorization endpoint is enabled by default, but it only exists if the application provides the beans the controller requires
            if (authorizationController != null && StringUtils.hasText(authorizationControllerConfiguration.getPath())) {
                builder.authorizationEndpoint(issuer + authorizationControllerConfiguration.getPath());
            }
        }
        List<String> scopesSupported = oauthAuthorizationServerControllerConfiguration.getScopesSupported();
        if (CollectionUtils.isNotEmpty(scopesSupported)) {
            builder.scopesSupported(List.copyOf(scopesSupported));
        }
        if (CollectionUtils.isNotEmpty(grantTypes)) {
            builder.grantTypesSupported(new ArrayList<>(grantTypes));
        }
        populateResponseTypesSupported(grantTypes, builder);
        populateCodeChallengeMethodsSupported(grantTypes, codeChallengeVerifier, builder);
        return builder.build();
    }

    private static void populateCodeChallengeMethodsSupported(Set<String> grantTypes,
                                                              CodeChallengeVerifier codeChallengeVerifier,
                                                              OauthAuthorizationServerMetadata.Builder builder) {
        if (!grantTypes.contains(GrantType.AUTHORIZATION_CODE.toString())) {
            return;
        }
        List<String> codeChallengeMethodsSupported = codeChallengeVerifier.getCodeChallengeMethodsSupported();
        if (CollectionUtils.isNotEmpty(codeChallengeMethodsSupported)) {
            builder.codeChallengeMethodsSupported(codeChallengeMethodsSupported);
        }
    }

    private static void populateResponseTypesSupported(Set<String> grantTypes,
                                                OauthAuthorizationServerMetadata.Builder builder) {
        List<String> responseTypesSupported = new ArrayList<>();
        if (grantTypes.stream().anyMatch(k -> k.equals(GrantType.AUTHORIZATION_CODE.toString()))) {
            responseTypesSupported.add(ResponseType.CODE.toString());
        }
        if (grantTypes.stream().anyMatch(k -> k.equals(GrantType.IMPLICIT.toString()))) {
            responseTypesSupported.add(ResponseType.TOKEN.toString());
        }
        builder.responseTypesSupported(responseTypesSupported);
    }
}
