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
package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Experimental;
import io.micronaut.core.order.OrderUtil;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.core.util.SupplierUtil;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.context.ServerContextPathProvider;
import io.micronaut.http.server.util.HttpHostResolver;
import io.micronaut.security.endpoints.OauthController;
import io.micronaut.security.endpoints.OauthControllerConfiguration;
import io.micronaut.security.endpoints.introspection.IntrospectionConfiguration;
import io.micronaut.security.endpoints.introspection.IntrospectionController;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

/**
 * Default implementation of {@link AuthorizationServerMetadataProvider}.
 * <p>
 * It populates the metadata from {@link AuthorizationServerMetadataConfiguration}, then derives the values which are still absent
 * from the endpoints of the application (the refresh token endpoint served by {@link OauthController} and the introspection endpoint
 * served by {@link IntrospectionController}), and finally applies every {@link AuthorizationServerMetadataCustomizer} bean in order.
 * <p>
 * The issuer is the configured issuer or, when it is not configured, the host resolved from the request by {@link HttpHostResolver}.
 * A request whose path component does not match the path component of the issuer is answered with {@code null}.
 *
 * @since 5.6.0
 */
@Requires(beans = { HttpHostResolver.class, ServerContextPathProvider.class })
@Requires(classes = HttpRequest.class)
@Experimental
@Singleton
public class DefaultAuthorizationServerMetadataProvider implements AuthorizationServerMetadataProvider<HttpRequest<?>> {

    private static final String SLASH = "/";
    private static final String GRANT_TYPE_REFRESH_TOKEN = "refresh_token";
    private static final String AUTH_METHOD_NONE = "none";

    /**
     * Authorization Server Metadata configuration.
     */
    protected final AuthorizationServerMetadataConfiguration configuration;

    /**
     * HTTP Host Resolver.
     */
    protected final HttpHostResolver httpHostResolver;

    /**
     * Server context path provider.
     */
    protected final ServerContextPathProvider serverContextPathProvider;

    private final List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> customizers;
    private final Supplier<@Nullable String> tokenEndpointPath;
    private final Supplier<@Nullable String> introspectionEndpointPath;

    /**
     * Authorization Server Metadata configuration
     *
     * @param configuration Authorization Server Metadata configuration
     * @param httpHostResolver HTTP Host Resolver
     * @param serverContextPathProvider Server context path provider
     * @param beanContext Bean Context used to check which endpoints of the application are enabled
     * @param customizers Authorization Server Metadata customizers
     */
    public DefaultAuthorizationServerMetadataProvider(AuthorizationServerMetadataConfiguration configuration,
                                                      HttpHostResolver httpHostResolver,
                                                      ServerContextPathProvider serverContextPathProvider,
                                                      BeanContext beanContext,
                                                      List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> customizers) {
        this.configuration = configuration;
        this.httpHostResolver = httpHostResolver;
        this.serverContextPathProvider = serverContextPathProvider;
        List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> sorted = new ArrayList<>(customizers);
        OrderUtil.sort(sorted);
        this.customizers = List.copyOf(sorted);
        this.tokenEndpointPath = SupplierUtil.memoized(() -> beanContext.containsBean(OauthController.class)
            ? beanContext.getBean(OauthControllerConfiguration.class).getPath()
            : null);
        this.introspectionEndpointPath = SupplierUtil.memoized(() -> beanContext.containsBean(IntrospectionController.class)
            ? beanContext.getBean(IntrospectionConfiguration.class).getPath()
            : null);
    }

    @Override
    @Nullable
    public AuthorizationServerMetadata get(@Nullable String path, @NonNull HttpRequest<?> request) {
        String issuer = issuer(request);
        if (!matchesIssuerPath(issuer, path)) {
            return null;
        }
        AuthorizationServerMetadata.Builder builder = builder(issuer, request);
        for (AuthorizationServerMetadataCustomizer<HttpRequest<?>> customizer : customizers) {
            customizer.customize(builder, request);
        }
        return builder.build();
    }

    /**
     * Returns the issuer identifier: the configured issuer or, if it is not configured, the host resolved from the request.
     *
     * @param request The HTTP request
     * @return The issuer identifier
     */
    @NonNull
    protected String issuer(@NonNull HttpRequest<?> request) {
        String issuer = configuration.getIssuer();
        return issuer != null ? issuer : httpHostResolver.resolve(request);
    }

    /**
     * Creates a builder populated with the issuer, the configured values and the values derived from the application's endpoints.
     *
     * @param issuer The issuer identifier
     * @param request The HTTP request
     * @return A builder
     */
    protected AuthorizationServerMetadata.@NonNull Builder builder(@NonNull String issuer, @NonNull HttpRequest<?> request) {
        AuthorizationServerMetadata.Builder builder = AuthorizationServerMetadata.builder()
            .issuer(issuer)
            .authorizationEndpoint(absoluteUrl(issuer, configuration.getAuthorizationEndpoint()))
            .tokenEndpoint(absoluteUrl(issuer, configuration.getTokenEndpoint()))
            .jwksUri(absoluteUrl(issuer, configuration.getJwksUri()))
            .registrationEndpoint(absoluteUrl(issuer, configuration.getRegistrationEndpoint()))
            .scopesSupported(configuration.getScopesSupported())
            .responseTypesSupported(configuration.getResponseTypesSupported())
            .responseModesSupported(configuration.getResponseModesSupported())
            .grantTypesSupported(configuration.getGrantTypesSupported())
            .tokenEndpointAuthMethodsSupported(configuration.getTokenEndpointAuthMethodsSupported())
            .tokenEndpointAuthSigningAlgValuesSupported(configuration.getTokenEndpointAuthSigningAlgValuesSupported())
            .serviceDocumentation(configuration.getServiceDocumentation())
            .uiLocalesSupported(configuration.getUiLocalesSupported())
            .opPolicyUri(configuration.getOpPolicyUri())
            .opTosUri(configuration.getOpTosUri())
            .revocationEndpoint(absoluteUrl(issuer, configuration.getRevocationEndpoint()))
            .revocationEndpointAuthMethodsSupported(configuration.getRevocationEndpointAuthMethodsSupported())
            .revocationEndpointAuthSigningAlgValuesSupported(configuration.getRevocationEndpointAuthSigningAlgValuesSupported())
            .introspectionEndpoint(absoluteUrl(issuer, configuration.getIntrospectionEndpoint()))
            .introspectionEndpointAuthMethodsSupported(configuration.getIntrospectionEndpointAuthMethodsSupported())
            .introspectionEndpointAuthSigningAlgValuesSupported(configuration.getIntrospectionEndpointAuthSigningAlgValuesSupported())
            .codeChallengeMethodsSupported(configuration.getCodeChallengeMethodsSupported());
        deriveTokenEndpoint(builder, issuer);
        deriveIntrospectionEndpoint(builder, issuer);
        return builder;
    }

    /**
     * Resolves a configured endpoint against the issuer. An absolute URL is returned as is.
     * A path is resolved against the origin (scheme, host and port) of the issuer, prefixed with the server context path.
     *
     * @param issuer The issuer identifier
     * @param pathOrUrl An absolute URL or a path
     * @return An absolute URL, or {@code null} if {@code pathOrUrl} is blank
     */
    @Nullable
    protected String absoluteUrl(@NonNull String issuer, @Nullable String pathOrUrl) {
        return AuthorizationServerMetadataUrls.absoluteUrl(issuer, pathOrUrl, serverContextPathProvider);
    }

    private void deriveTokenEndpoint(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull String issuer) {
        if (builder.getTokenEndpoint() != null) {
            return;
        }
        String path = tokenEndpointPath.get();
        if (path == null) {
            return;
        }
        builder.tokenEndpoint(absoluteUrl(issuer, path));
        if (CollectionUtils.isEmpty(builder.getGrantTypesSupported())) {
            builder.grantTypesSupported(List.of(GRANT_TYPE_REFRESH_TOKEN));
        }
        if (CollectionUtils.isEmpty(builder.getTokenEndpointAuthMethodsSupported())) {
            builder.tokenEndpointAuthMethodsSupported(List.of(AUTH_METHOD_NONE));
        }
    }

    private void deriveIntrospectionEndpoint(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull String issuer) {
        if (builder.getIntrospectionEndpoint() != null) {
            return;
        }
        String path = introspectionEndpointPath.get();
        if (path != null) {
            builder.introspectionEndpoint(absoluteUrl(issuer, path));
        }
    }

    private static boolean matchesIssuerPath(@NonNull String issuer, @Nullable String requestedPath) {
        String issuerPath = URI.create(issuer).getPath();
        return withoutTrailingSlash(issuerPath).equals(withoutTrailingSlash(requestedPath));
    }

    @NonNull
    private static String withoutTrailingSlash(@Nullable String path) {
        if (path == null) {
            return "";
        }
        String result = path;
        while (result.endsWith(SLASH)) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }
}
