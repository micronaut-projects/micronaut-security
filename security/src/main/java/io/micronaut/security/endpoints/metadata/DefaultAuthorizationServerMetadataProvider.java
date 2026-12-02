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

import io.micronaut.context.BeanProvider;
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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * Default implementation of {@link AuthorizationServerMetadataProvider}.
 * <p>
 * It populates the metadata from {@link AuthorizationServerMetadataConfiguration}, then derives the values which are still absent
 * from the endpoints of the application (the refresh token endpoint served by {@link OauthController} and the introspection endpoint
 * served by {@link IntrospectionController}), and finally applies every {@link AuthorizationServerMetadataCustomizer} bean in order.
 * <p>
 * The issuer is the configured issuer or, when it is not configured, the host resolved from the request by {@link HttpHostResolver}.
 * A request whose path component does not match the path component of the issuer is answered with {@code null}, and so is a request
 * whose issuer is not an absolute URI with a host, for example because a forwarded host header is malformed.
 *
 * @since 5.6.0
 */
@Requires(beans = { HttpHostResolver.class, ServerContextPathProvider.class })
@Requires(classes = HttpRequest.class)
@Experimental
@Singleton
public class DefaultAuthorizationServerMetadataProvider implements AuthorizationServerMetadataProvider<HttpRequest<?>> {

    private static final Logger LOG = LoggerFactory.getLogger(DefaultAuthorizationServerMetadataProvider.class);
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
    private final AtomicBoolean invalidConfiguredIssuerLogged = new AtomicBoolean();
    private final Set<String> invalidPropertiesLogged = ConcurrentHashMap.newKeySet();

    /**
     * Creates the provider.
     *
     * @param configuration Authorization Server Metadata configuration
     * @param httpHostResolver HTTP Host Resolver
     * @param serverContextPathProvider Server context path provider
     * @param oauthController Refresh token controller, present when the refresh token endpoint is enabled
     * @param oauthControllerConfiguration Refresh token controller configuration
     * @param introspectionController Introspection controller, present when the introspection endpoint is enabled
     * @param introspectionConfiguration Introspection controller configuration
     * @param customizers Authorization Server Metadata customizers
     */
    @SuppressWarnings("ParameterNumber")
    public DefaultAuthorizationServerMetadataProvider(AuthorizationServerMetadataConfiguration configuration,
                                                      HttpHostResolver httpHostResolver,
                                                      ServerContextPathProvider serverContextPathProvider,
                                                      BeanProvider<OauthController> oauthController,
                                                      BeanProvider<OauthControllerConfiguration> oauthControllerConfiguration,
                                                      BeanProvider<IntrospectionController> introspectionController,
                                                      BeanProvider<IntrospectionConfiguration> introspectionConfiguration,
                                                      List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> customizers) {
        this.configuration = configuration;
        this.httpHostResolver = httpHostResolver;
        this.serverContextPathProvider = serverContextPathProvider;
        List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> sorted = new ArrayList<>(customizers);
        OrderUtil.sort(sorted);
        this.customizers = List.copyOf(sorted);
        this.tokenEndpointPath = SupplierUtil.memoized(() -> oauthController.isPresent()
            ? oauthControllerConfiguration.get().getPath()
            : null);
        this.introspectionEndpointPath = SupplierUtil.memoized(() -> introspectionController.isPresent()
            ? introspectionConfiguration.get().getPath()
            : null);
    }

    @Override
    @Nullable
    public AuthorizationServerMetadata get(@Nullable String path, @NonNull HttpRequest<?> request) {
        String issuer = issuer(request);
        URI issuerUri = parseIssuer(issuer);
        if (issuerUri == null) {
            return null;
        }
        if (!matchesIssuerPath(issuerUri, path)) {
            LOG.debug("The requested path does not match the path component [{}] of the issuer. {} answers 404.",
                issuerUri.getPath(), AuthorizationServerMetadataConfiguration.PATH);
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
            .authorizationEndpoint(configuredUrl(issuer, "authorization-endpoint", configuration.getAuthorizationEndpoint()))
            .tokenEndpoint(configuredUrl(issuer, "token-endpoint", configuration.getTokenEndpoint()))
            .jwksUri(configuredUrl(issuer, "jwks-uri", configuration.getJwksUri()))
            .registrationEndpoint(configuredUrl(issuer, "registration-endpoint", configuration.getRegistrationEndpoint()))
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
            .revocationEndpoint(configuredUrl(issuer, "revocation-endpoint", configuration.getRevocationEndpoint()))
            .revocationEndpointAuthMethodsSupported(configuration.getRevocationEndpointAuthMethodsSupported())
            .revocationEndpointAuthSigningAlgValuesSupported(configuration.getRevocationEndpointAuthSigningAlgValuesSupported())
            .introspectionEndpoint(configuredUrl(issuer, "introspection-endpoint", configuration.getIntrospectionEndpoint()))
            .introspectionEndpointAuthMethodsSupported(configuration.getIntrospectionEndpointAuthMethodsSupported())
            .introspectionEndpointAuthSigningAlgValuesSupported(configuration.getIntrospectionEndpointAuthSigningAlgValuesSupported())
            .codeChallengeMethodsSupported(configuration.getCodeChallengeMethodsSupported());
        deriveTokenEndpoint(builder, issuer);
        deriveIntrospectionEndpoint(builder, issuer);
        return builder;
    }

    @Nullable
    private String configuredUrl(@NonNull String issuer, @NonNull String property, @Nullable String value) {
        String url = absoluteUrl(issuer, value);
        if (url == null && value != null && invalidPropertiesLogged.add(property)) {
            LOG.warn("{}.{} [{}] is neither an absolute URL with a host nor a path starting with /. The claim is omitted.",
                AuthorizationServerMetadataConfiguration.PREFIX, property, value);
        }
        return url;
    }

    @Nullable
    private String absoluteUrl(@NonNull String issuer, @Nullable String pathOrUrl) {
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

    /**
     * Parses the issuer. A malformed issuer, for example derived from a malformed forwarded host header, yields {@code null}
     * so that the request is answered with 404 instead of an error.
     *
     * @param issuer The issuer identifier
     * @return The issuer URI, or {@code null} if it is not an absolute URI with a host
     */
    @Nullable
    private URI parseIssuer(@NonNull String issuer) {
        URI uri;
        try {
            uri = new URI(issuer);
        } catch (URISyntaxException e) {
            uri = null;
        }
        if (uri != null && uri.getScheme() != null && uri.getHost() != null) {
            return uri;
        }
        if (configuration.getIssuer() != null) {
            if (invalidConfiguredIssuerLogged.compareAndSet(false, true)) {
                LOG.warn("{}.issuer [{}] is not an absolute URI with a host, for example https://as.example.com/tenant1. {} answers 404.",
                    AuthorizationServerMetadataConfiguration.PREFIX, issuer, AuthorizationServerMetadataConfiguration.PATH);
            }
        } else {
            LOG.debug("The issuer derived from the request is not an absolute URI with a host. {} answers 404.",
                AuthorizationServerMetadataConfiguration.PATH);
        }
        return null;
    }

    private static boolean matchesIssuerPath(@NonNull URI issuer, @Nullable String requestedPath) {
        String issuerPath = issuer.getPath();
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
