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
    private static final char SLASH = '/';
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
    private final PreparedEndpointUrl authorizationEndpoint = new PreparedEndpointUrl();
    private final PreparedEndpointUrl tokenEndpoint = new PreparedEndpointUrl();
    private final PreparedEndpointUrl jwksUri = new PreparedEndpointUrl();
    private final PreparedEndpointUrl registrationEndpoint = new PreparedEndpointUrl();
    private final PreparedEndpointUrl revocationEndpoint = new PreparedEndpointUrl();
    private final PreparedEndpointUrl introspectionEndpoint = new PreparedEndpointUrl();
    private final PreparedEndpointUrl derivedTokenEndpoint = new PreparedEndpointUrl();
    private final PreparedEndpointUrl derivedIntrospectionEndpoint = new PreparedEndpointUrl();
    private volatile ParsedIssuer parsedIssuer = new ParsedIssuer(null, null);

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
        String origin = AuthorizationServerMetadataUrls.origin(issuer);
        AuthorizationServerMetadata.Builder builder = AuthorizationServerMetadata.builder()
            .issuer(issuer)
            .authorizationEndpoint(configuredUrl(authorizationEndpoint, origin, "authorization-endpoint", configuration.getAuthorizationEndpoint()))
            .tokenEndpoint(configuredUrl(tokenEndpoint, origin, "token-endpoint", configuration.getTokenEndpoint()))
            .jwksUri(configuredUrl(jwksUri, origin, "jwks-uri", configuration.getJwksUri()))
            .registrationEndpoint(configuredUrl(registrationEndpoint, origin, "registration-endpoint", configuration.getRegistrationEndpoint()))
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
            .revocationEndpoint(configuredUrl(revocationEndpoint, origin, "revocation-endpoint", configuration.getRevocationEndpoint()))
            .revocationEndpointAuthMethodsSupported(configuration.getRevocationEndpointAuthMethodsSupported())
            .revocationEndpointAuthSigningAlgValuesSupported(configuration.getRevocationEndpointAuthSigningAlgValuesSupported())
            .introspectionEndpoint(configuredUrl(introspectionEndpoint, origin, "introspection-endpoint", configuration.getIntrospectionEndpoint()))
            .introspectionEndpointAuthMethodsSupported(configuration.getIntrospectionEndpointAuthMethodsSupported())
            .introspectionEndpointAuthSigningAlgValuesSupported(configuration.getIntrospectionEndpointAuthSigningAlgValuesSupported())
            .codeChallengeMethodsSupported(configuration.getCodeChallengeMethodsSupported());
        deriveTokenEndpoint(builder, origin);
        deriveIntrospectionEndpoint(builder, origin);
        return builder;
    }

    @Nullable
    private String configuredUrl(@NonNull PreparedEndpointUrl url, @NonNull String origin, @NonNull String property, @Nullable String value) {
        return url.resolve(value, origin, serverContextPathProvider, invalid ->
            LOG.warn("{}.{} [{}] is neither an absolute URL with a host nor a path starting with /. The claim is omitted.",
                AuthorizationServerMetadataConfiguration.PREFIX, property, invalid));
    }

    @Nullable
    private String derivedUrl(@NonNull PreparedEndpointUrl url, @NonNull String origin, @NonNull String path) {
        return url.resolve(AuthorizationServerMetadataUrls.withLeadingSlash(path), origin, serverContextPathProvider, invalid ->
            LOG.warn("The path [{}] of an endpoint of the application is not a valid path. The claim is omitted.", invalid));
    }

    private void deriveTokenEndpoint(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull String origin) {
        if (builder.getTokenEndpoint() != null) {
            return;
        }
        String path = tokenEndpointPath.get();
        if (path == null) {
            return;
        }
        builder.tokenEndpoint(derivedUrl(derivedTokenEndpoint, origin, path));
        if (CollectionUtils.isEmpty(builder.getGrantTypesSupported())) {
            builder.grantTypesSupported(List.of(GRANT_TYPE_REFRESH_TOKEN));
        }
        if (CollectionUtils.isEmpty(builder.getTokenEndpointAuthMethodsSupported())) {
            builder.tokenEndpointAuthMethodsSupported(List.of(AUTH_METHOD_NONE));
        }
    }

    private void deriveIntrospectionEndpoint(AuthorizationServerMetadata.@NonNull Builder builder, @NonNull String origin) {
        if (builder.getIntrospectionEndpoint() != null) {
            return;
        }
        String path = introspectionEndpointPath.get();
        if (path != null) {
            builder.introspectionEndpoint(derivedUrl(derivedIntrospectionEndpoint, origin, path));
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
        ParsedIssuer cached = parsedIssuer;
        if (issuer.equals(cached.raw())) {
            return cached.uri();
        }
        URI uri;
        try {
            uri = new URI(issuer);
        } catch (URISyntaxException e) {
            uri = null;
        }
        if (uri != null && uri.getScheme() != null && uri.getHost() != null) {
            parsedIssuer = new ParsedIssuer(issuer, uri);
            return uri;
        }
        if (configuration.getIssuer() != null) {
            // The configured issuer is cached, so the warning is logged once per configured value.
            parsedIssuer = new ParsedIssuer(issuer, null);
            LOG.warn("{}.issuer [{}] is not an absolute URI with a host, for example https://as.example.com/tenant1. {} answers 404.",
                AuthorizationServerMetadataConfiguration.PREFIX, issuer, AuthorizationServerMetadataConfiguration.PATH);
        } else {
            LOG.debug("The issuer derived from the request is not an absolute URI with a host. {} answers 404.",
                AuthorizationServerMetadataConfiguration.PATH);
        }
        return null;
    }

    /**
     * Compares the path components, ignoring trailing slashes, in linear time and without allocating: the requested path is
     * controlled by the client.
     */
    private static boolean matchesIssuerPath(@NonNull URI issuer, @Nullable String requestedPath) {
        String issuerPath = issuer.getPath();
        String path = requestedPath == null ? "" : requestedPath;
        int issuerEnd = endWithoutTrailingSlashes(issuerPath);
        return issuerEnd == endWithoutTrailingSlashes(path) && issuerPath.regionMatches(0, path, 0, issuerEnd);
    }

    private static int endWithoutTrailingSlashes(@NonNull String path) {
        int end = path.length();
        while (end > 0 && path.charAt(end - 1) == SLASH) {
            end--;
        }
        return end;
    }

    /**
     * The last issuer parsed. The configured issuer is the same on every request, so it is parsed once per value.
     *
     * @param raw The issuer
     * @param uri The parsed issuer, or {@code null} if it is invalid
     */
    private record ParsedIssuer(@Nullable String raw, @Nullable URI uri) {
    }
}
