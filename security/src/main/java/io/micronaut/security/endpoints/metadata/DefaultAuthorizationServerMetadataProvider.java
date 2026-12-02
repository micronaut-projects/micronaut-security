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
import io.micronaut.core.util.StringUtils;
import io.micronaut.core.util.SupplierUtil;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.context.ServerContextPathProvider;
import io.micronaut.http.server.HttpServerConfiguration;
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
import java.util.Locale;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.regex.Pattern;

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
    private static final String HTTP = "http";
    private static final String HTTPS = "https";
    private static final String HOST_RESOLVER_FALLBACK = "http://localhost";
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
    private final AbsoluteUrl serviceDocumentation = new AbsoluteUrl("service-documentation");
    private final AbsoluteUrl opPolicyUri = new AbsoluteUrl("op-policy-uri");
    private final AbsoluteUrl opTosUri = new AbsoluteUrl("op-tos-uri");
    private volatile ParsedIssuer parsedIssuer = new ParsedIssuer(null, null, null);
    private final List<Pattern> allowedHosts;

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
     * @param hostResolutionConfiguration Host resolution configuration of the server, used to recognise the fallback of the host
     *                                    resolver for a host which is not allowed
     */
    @SuppressWarnings("ParameterNumber")
    public DefaultAuthorizationServerMetadataProvider(AuthorizationServerMetadataConfiguration configuration,
                                                      HttpHostResolver httpHostResolver,
                                                      ServerContextPathProvider serverContextPathProvider,
                                                      BeanProvider<OauthController> oauthController,
                                                      BeanProvider<OauthControllerConfiguration> oauthControllerConfiguration,
                                                      BeanProvider<IntrospectionController> introspectionController,
                                                      BeanProvider<IntrospectionConfiguration> introspectionConfiguration,
                                                      List<AuthorizationServerMetadataCustomizer<HttpRequest<?>>> customizers,
                                                      HttpServerConfiguration.@Nullable HostResolutionConfiguration hostResolutionConfiguration) {
        this.configuration = configuration;
        this.allowedHosts = hostResolutionConfiguration == null ? List.of() : List.copyOf(hostResolutionConfiguration.getAllowedHosts());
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
        if (isRejectedHostFallback(issuer)) {
            LOG.debug("The host of the request is not allowed by micronaut.server.host-resolution.allowed-hosts. {} answers 404.",
                AuthorizationServerMetadataConfiguration.PATH);
            return null;
        }
        URI issuerUri = parseIssuer(issuer);
        if (issuerUri == null) {
            return null;
        }
        if (!matchesIssuerPath(issuerUri, path)) {
            LOG.debug("The requested path does not match the path component of the issuer. {} answers 404.",
                AuthorizationServerMetadataConfiguration.PATH);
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
            .serviceDocumentation(serviceDocumentation.validate(configuration.getServiceDocumentation()))
            .uiLocalesSupported(configuration.getUiLocalesSupported())
            .opPolicyUri(opPolicyUri.validate(configuration.getOpPolicyUri()))
            .opTosUri(opTosUri.validate(configuration.getOpTosUri()))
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
            // The value is not logged: it may carry credentials in its user information.
            LOG.warn("{}.{} is neither an absolute http or https URL with a host and without user information nor a path starting with /. The claim is omitted.",
                AuthorizationServerMetadataConfiguration.PREFIX, property));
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
     * Whether an issuer which is not the configured issuer, typically derived from the request, may be published.
     * The default accepts only an origin: an {@code http} or {@code https} URI with a host and without user information, path, query
     * or fragment, which is what {@link HttpHostResolver} returns. Values built from request headers with any other shape, for example
     * {@code https://as.example.com@evil.example} or {@code https://evil.example#.example.com}, are rejected and answered with 404.
     * <p>
     * Override it to accept the issuers a subclass builds in {@link #issuer(HttpRequest)}, for example issuers with a path component
     * for multiple tenants. Accept only issuers you control.
     *
     * @param issuer The parsed issuer, an absolute URI with a host
     * @return Whether the issuer is accepted
     */
    protected boolean acceptsNonConfiguredIssuer(@NonNull URI issuer) {
        String scheme = issuer.getScheme().toLowerCase(Locale.ROOT);
        return (HTTP.equals(scheme) || HTTPS.equals(scheme))
            && issuer.getRawUserInfo() == null
            && StringUtils.isEmpty(issuer.getRawPath())
            && issuer.getRawQuery() == null
            && issuer.getRawFragment() == null;
    }

    /**
     * Whether the issuer is the fallback of the host resolver for a host which {@code micronaut.server.host-resolution.allowed-hosts}
     * does not allow. Such a request gets no document instead of a document for {@code http://localhost}.
     */
    private boolean isRejectedHostFallback(@NonNull String issuer) {
        if (configuration.getIssuer() != null || allowedHosts.isEmpty() || !HOST_RESOLVER_FALLBACK.equals(issuer)) {
            return false;
        }
        for (Pattern allowedHost : allowedHosts) {
            if (allowedHost.matcher(issuer).matches()) {
                return false;
            }
        }
        return true;
    }

    /**
     * Parses the issuer. A malformed issuer, for example derived from a malformed forwarded host header, yields {@code null}
     * so that the request is answered with 404 instead of an error.
     *
     * @param issuer The issuer identifier
     * @return The issuer URI, or {@code null} if it is not an absolute URI with a host or it is not accepted
     */
    @Nullable
    private URI parseIssuer(@NonNull String issuer) {
        String configuredIssuer = configuration.getIssuer();
        ParsedIssuer cached = parsedIssuer;
        if (issuer.equals(cached.raw()) && Objects.equals(configuredIssuer, cached.configured())) {
            return cached.uri();
        }
        URI uri;
        try {
            uri = new URI(issuer);
        } catch (URISyntaxException e) {
            uri = null;
        }
        boolean configured = issuer.equals(configuredIssuer);
        if (configured && uri != null && uri.getRawUserInfo() != null) {
            parsedIssuer = new ParsedIssuer(issuer, configuredIssuer, null);
            // The value is not logged: its user information may be a credential.
            LOG.warn("{}.issuer contains user information. {} answers 404.",
                AuthorizationServerMetadataConfiguration.PREFIX, AuthorizationServerMetadataConfiguration.PATH);
            return null;
        }
        if (uri != null && uri.getScheme() != null && uri.getHost() != null && (configured || acceptsNonConfiguredIssuer(uri))) {
            parsedIssuer = new ParsedIssuer(issuer, configuredIssuer, uri);
            return uri;
        }
        if (configured) {
            // The configured issuer is cached, so the warning is logged once per configured value.
            parsedIssuer = new ParsedIssuer(issuer, configuredIssuer, null);
            LOG.warn("{}.issuer [{}] is not an absolute URI with a host, for example https://as.example.com/tenant1. {} answers 404.",
                AuthorizationServerMetadataConfiguration.PREFIX, issuer, AuthorizationServerMetadataConfiguration.PATH);
        } else {
            LOG.debug("The issuer is not the configured issuer and is not accepted, for example a malformed host from the request. {} answers 404.",
                AuthorizationServerMetadataConfiguration.PATH);
        }
        return null;
    }

    /**
     * Compares the path components, ignoring trailing slashes, in linear time and without allocating: the requested path is
     * controlled by the client. An issuer without a path component is served only at the well-known path itself, so that
     * {@code /.well-known/oauth-authorization-server/} does not serve it beside a proxy which answers the well-known path.
     */
    private static boolean matchesIssuerPath(@NonNull URI issuer, @Nullable String requestedPath) {
        String issuerPath = issuer.getPath();
        int issuerEnd = endWithoutTrailingSlashes(issuerPath);
        if (issuerEnd == 0) {
            return requestedPath == null;
        }
        String path = requestedPath == null ? "" : requestedPath;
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
     * A configured value which must be an absolute http or https URL. It is validated once per value; an invalid value is omitted
     * and logged once, without the value, which may carry credentials.
     */
    private static final class AbsoluteUrl {
        private final String property;
        private volatile Validated validated = new Validated(null, false);

        private AbsoluteUrl(@NonNull String property) {
            this.property = property;
        }

        @Nullable
        String validate(@Nullable String value) {
            Validated current = validated;
            if (!Objects.equals(current.raw(), value)) {
                current = new Validated(value, AuthorizationServerMetadataUrls.isHttpUrl(value));
                validated = current;
                if (!current.valid() && value != null) {
                    LOG.warn("{}.{} is not an absolute http or https URL with a host and without user information. The claim is omitted.",
                        AuthorizationServerMetadataConfiguration.PREFIX, property);
                }
            }
            return current.valid() ? value : null;
        }

        private record Validated(@Nullable String raw, boolean valid) {
        }
    }

    /**
     * The last issuer parsed. The configured issuer is the same on every request, so it is parsed once per value.
     *
     * @param raw The issuer
     * @param configured The configured issuer when it was parsed
     * @param uri The parsed issuer, or {@code null} if it is invalid
     */
    private record ParsedIssuer(@Nullable String raw, @Nullable String configured, @Nullable URI uri) {
    }
}
