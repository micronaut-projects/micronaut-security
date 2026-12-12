/*
 * Copyright 2017-2023 original authors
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
package io.micronaut.security.oauth2.endpoint.token.request;

import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.inject.BeanDefinition;
import org.jspecify.annotations.NonNull;
import io.micronaut.core.util.StringUtils;
import io.micronaut.core.util.SupplierUtil;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.http.client.LoadBalancerResolver;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.configuration.OauthConfigurationProperties;
import io.micronaut.security.oauth2.configuration.OpenIdClientConfiguration;
import io.micronaut.security.oauth2.configuration.endpoints.ClientAssertionConfiguration;
import io.micronaut.security.oauth2.configuration.endpoints.SecureEndpointConfiguration;
import io.micronaut.security.oauth2.endpoint.AuthenticationMethods;
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ClientAssertionGenerator;
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.LocalClientAssertionGenerator;
import io.micronaut.security.oauth2.endpoint.token.request.clientauth.ReactiveClientAssertionGenerator;
import io.micronaut.security.oauth2.endpoint.token.request.context.TokenRequestContext;
import io.micronaut.security.oauth2.endpoint.token.response.TokenResponse;
import io.micronaut.security.oauth2.grants.AsMap;
import io.micronaut.security.oauth2.grants.SecureGrant;
import io.micronaut.security.oauth2.grants.SecureGrantMap;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.security.utils.NoRedirectHttpClientConfiguration;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Singleton;
import java.util.Collections;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.function.Supplier;

import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

/**
 * The default implementation of {@link TokenEndpointClient}.
 *
 * <p>The HTTP clients this class creates never follow redirects. The default client copies the settings of the
 * {@link HttpClientConfiguration}. If an {@link HttpClientConfiguration} bean named after the provider exists
 * ({@code micronaut.http.services.<provider>.*}), or an {@link HttpClient} bean named after the provider is declared,
 * a client is created from that configuration (or from the default configuration when only the client bean exists) with
 * the load balancer of the service. The named {@link HttpClient} bean itself is not used, because its redirect policy
 * cannot be enforced.</p>
 *
 * <p>When the token endpoint supports {@code private_key_jwt} and a {@link ClientAssertionGenerator} or
 * {@link ReactiveClientAssertionGenerator} bean named after the client exists, the request is authenticated with a client
 * assertion (RFC 7523). A {@link ClientAssertionGenerator} is resolved, created, and called on the
 * {@code TaskExecutors.BLOCKING} executor.</p>
 *
 * @author James Kleeh
 * @since 1.2.0
 */
@Requires(beans = HttpClientConfiguration.class)
@Singleton
public class DefaultTokenEndpointClient implements TokenEndpointClient  {

    private static final Logger LOG = LoggerFactory.getLogger(DefaultTokenEndpointClient.class);

    private final @Nullable BeanContext beanContext;
    private final Supplier<HttpClient> defaultTokenClient;
    private final @Nullable HttpClientConfiguration defaultClientConfiguration;
    private final ConcurrentHashMap<String, HttpClient> tokenClients = new ConcurrentHashMap<>();
    private final Set<HttpClient> createdClients = ConcurrentHashMap.newKeySet();
    private final boolean ownsDefaultClient;
    private final Set<String> clientsWarnedOfMissingClientAssertion = ConcurrentHashMap.newKeySet();
    private final Set<String> clientsWarnedOfIgnoredGenerator = ConcurrentHashMap.newKeySet();
    private final Set<String> clientsWarnedOfUnusedClientAssertion = ConcurrentHashMap.newKeySet();
    private final Supplier<Scheduler> blockingScheduler;

    /**
     * @param beanContext The bean context
     * @param defaultClientConfiguration The default client configuration. Its settings are copied, but the client created
     *                                   from it never follows redirects.
     */
    public DefaultTokenEndpointClient(@NonNull BeanContext beanContext,
                                      HttpClientConfiguration defaultClientConfiguration) {
        this(beanContext,
            () -> beanContext.createBean(HttpClient.class, LoadBalancer.empty(), new NoRedirectHttpClientConfiguration(defaultClientConfiguration)),
            defaultClientConfiguration,
            true);
    }

    /**
     * @param beanContext Bean Context
     * @param defaultTokenClientSupplier Default Token Client Supplier. The caller is responsible for configuring the client so that it does not follow redirects.
     */
    public DefaultTokenEndpointClient(@Nullable BeanContext beanContext,
                                      Supplier<HttpClient> defaultTokenClientSupplier) {
        this(beanContext, defaultTokenClientSupplier, null, false);
    }

    private DefaultTokenEndpointClient(@Nullable BeanContext beanContext,
                                       Supplier<HttpClient> defaultTokenClientSupplier,
                                       @Nullable HttpClientConfiguration defaultClientConfiguration,
                                       boolean ownsDefaultClient) {
        this.beanContext = beanContext;
        this.defaultTokenClient = SupplierUtil.memoized(defaultTokenClientSupplier);
        this.defaultClientConfiguration = defaultClientConfiguration;
        this.ownsDefaultClient = ownsDefaultClient;
        this.blockingScheduler = SupplierUtil.memoized(() -> Schedulers.fromExecutorService(
            Objects.requireNonNull(beanContext).getBean(ExecutorService.class, Qualifiers.byName(TaskExecutors.BLOCKING))));
    }

    /**
     * Without a bean context, this client cannot find client assertion generator beans, so it does not support
     * {@code private_key_jwt} authentication.
     *
     * @param client HttpClient. The caller is responsible for configuring the client so that it does not follow redirects.
     */
    public DefaultTokenEndpointClient(HttpClient client) {
        this(null, () -> client);
    }

    @NonNull
    @Override
    public <G, R extends TokenResponse> Publisher<R> sendRequest(TokenRequestContext<G, R> requestContext) {
        if (LOG.isTraceEnabled()) {
            LOG.trace("Sending request to token endpoint [{}]", requestContext.getEndpoint().getUrl());
        }

        return Mono.defer(() -> {
            MutableHttpRequest<G> request = HttpRequest.POST(requestContext.getEndpoint().getUrl(), requestContext.getGrant())
                .contentType(requestContext.getMediaType())
                .accept(MediaType.APPLICATION_JSON_TYPE);
            return secure(request, requestContext);
        }).flatMapMany(securedRequest -> getClient(requestContext.getClientConfiguration().getName())
            .retrieve(securedRequest, requestContext.getResponseType(), requestContext.getErrorResponseType()));
    }

    private <G, R extends TokenResponse> Mono<MutableHttpRequest<?>> secure(MutableHttpRequest<G> request,
                                                                            TokenRequestContext<G, R> requestContext) {
        OauthClientConfiguration clientConfiguration = requestContext.getClientConfiguration();
        Optional<ClientAssertionConfiguration> clientAssertion = clientConfiguration.getToken()
            .flatMap(SecureEndpointConfiguration::getClientAssertion);
        boolean explicitlyRequired = clientConfiguration.getToken()
            .flatMap(SecureEndpointConfiguration::getAuthenticationMethod)
            .filter(AuthenticationMethods.PRIVATE_KEY_JWT::equals).isPresent()
            || clientConfiguration.getOpenid().flatMap(OpenIdClientConfiguration::getToken)
                .flatMap(SecureEndpointConfiguration::getAuthenticationMethod)
                .filter(AuthenticationMethods.PRIVATE_KEY_JWT::equals).isPresent();
        if (supportsPrivateKeyJwt(requestContext)) {
            ClientAssertionConfiguration configuration = clientAssertion.orElse(null);
            Mono<Optional<ReactiveClientAssertionGenerator>> generator = Mono.fromCallable(() -> findClientAssertionGenerator(clientConfiguration, configuration));
            if (createsBlockingGenerator(clientConfiguration.getName(), configuration)) {
                generator = generator.subscribeOn(blockingScheduler.get());
            }
            return generator.flatMap(clientAssertionGenerator -> {
                if (clientAssertionGenerator.isPresent()) {
                    return secureRequestWithClientAssertion(request, clientConfiguration, clientAssertionGenerator.get());
                }
                if (clientAssertion.isPresent()) {
                    return Mono.error(missingGeneratorException(clientConfiguration.getName(), clientAssertion.get()));
                }
                if (explicitlyRequired) {
                    return Mono.error(new ConfigurationException("OAuth client '" + clientConfiguration.getName()
                        + "' requires private_key_jwt but has no client assertion generator"));
                }
                secureRequest(request, requestContext);
                return Mono.just(request);
            });
        }
        String name = clientConfiguration.getName();
        if (explicitlyRequired || clientAssertion.filter(ClientAssertionConfiguration::isRemoteSigningEnabled).isPresent()) {
            return Mono.error(new ConfigurationException("OAuth client '" + name + "' is configured for private_key_jwt, but its token endpoint supports only "
                + requestContext.getEndpoint().getAuthenticationMethodsSupported() + ". Set " + propertyPrefix(name)
                + "token.authentication-method (OAuth 2.0) or " + propertyPrefix(name)
                + "openid.token.authentication-method (OpenID Connect) to private_key_jwt; refusing to fall back to another client authentication method"));
        }
        if (clientAssertion.isPresent() && clientsWarnedOfUnusedClientAssertion.add(name) && LOG.isWarnEnabled()) {
            LOG.warn("OAuth client '{}' configures {}token.client-assertion, but its token endpoint supports only {}, so no client assertion is sent. Set {}token.authentication-method (OAuth 2.0) or {}openid.token.authentication-method (OpenID Connect) to private_key_jwt",
                name, propertyPrefix(name), requestContext.getEndpoint().getAuthenticationMethodsSupported(), propertyPrefix(name), propertyPrefix(name));
        }
        secureRequest(request, requestContext);
        return Mono.just(request);
    }

    private static ConfigurationException missingGeneratorException(String name, ClientAssertionConfiguration clientAssertion) {
        if (clientAssertion.isRemoteSigningEnabled()) {
            return new ConfigurationException("OAuth client '" + name + "' sets " + propertyPrefix(name)
                + "token.client-assertion.remote-signing-enabled, but no ClientAssertionGenerator or ReactiveClientAssertionGenerator bean annotated @Named(\"" + name + "\") exists");
        }
        return new ConfigurationException("OAuth client '" + name + "' configures " + propertyPrefix(name)
            + "token.client-assertion for local signing, but the local signer is not available: set " + propertyPrefix(name)
            + "token.authentication-method to private_key_jwt and add the micronaut-security-jwt dependency");
    }

    private static String propertyPrefix(String clientName) {
        return OauthConfigurationProperties.PREFIX + ".clients." + clientName + ".";
    }

    /**
     * Whether resolving the client's generator may create a blocking bean, which must not happen on an event loop
     * thread. Only bean definitions are inspected, so no bean is created here.
     *
     * @return {@code true} for local signing, whose signer reads and parses the private key, or when the client has an
     * application {@link ClientAssertionGenerator}, whose construction may perform I/O (for example, to reach a KMS or HSM)
     */
    private boolean createsBlockingGenerator(String clientName, @Nullable ClientAssertionConfiguration clientAssertion) {
        if (beanContext == null) {
            return false;
        }
        if (isLocalSigning(clientAssertion)) {
            return true;
        }
        // The local signer is exposed only as a LocalClientAssertionGenerator, so only application generators match
        return !beanContext.getBeanDefinitions(ClientAssertionGenerator.class, Qualifiers.byName(clientName)).isEmpty();
    }

    private static boolean isLocalSigning(@Nullable ClientAssertionConfiguration clientAssertion) {
        return clientAssertion != null && !clientAssertion.isRemoteSigningEnabled();
    }

    private <G, R extends TokenResponse> boolean supportsPrivateKeyJwt(TokenRequestContext<G, R> requestContext) {
        Set<String> authMethodsSupported = requestContext.getEndpoint().getAuthenticationMethodsSupported();
        return authMethodsSupported != null && authMethodsSupported.contains(AuthenticationMethods.PRIVATE_KEY_JWT);
    }

    /**
     * Resolves the client assertion generator named after the client. The configuration decides which one applies:
     * the generator signing with {@code token.client-assertion.private-key} unless {@code remote-signing-enabled} is
     * {@code true}, and otherwise an application {@link ClientAssertionGenerator} or {@link ReactiveClientAssertionGenerator}.
     * A blocking generator is adapted to run on the blocking executor. Without a generator,
     * {@link #secureRequest(MutableHttpRequest, TokenRequestContext)} applies.
     *
     * <p>Each generator is resolved like any other bean, with {@link BeanContext#findBean(Class, io.micronaut.context.Qualifier)}: among
     * several candidates of a type, a {@code @Primary} one, the one of highest precedence, or a non-{@code @Secondary}
     * one is chosen. Only the chosen bean is created.</p>
     *
     * @throws io.micronaut.context.exceptions.NonUniqueBeanException if the client has several generators of a type
     *                                                                and none of them is preferred
     * @throws ConfigurationException if the client has both a blocking and a reactive application generator
     */
    private Optional<ReactiveClientAssertionGenerator> findClientAssertionGenerator(OauthClientConfiguration clientConfiguration,
                                                                                    @Nullable ClientAssertionConfiguration clientAssertion) {
        if (beanContext == null) {
            return Optional.empty();
        }
        String name = clientConfiguration.getName();
        if (isLocalSigning(clientAssertion)) {
            beanContext.getBeanDefinitions(ClientAssertionGenerator.class, Qualifiers.byName(name))
                .forEach(definition -> warnOfIgnoredGenerator(name, definition));
            beanContext.getBeanDefinitions(ReactiveClientAssertionGenerator.class, Qualifiers.byName(name))
                .forEach(definition -> warnOfIgnoredGenerator(name, definition));
            return beanContext.findBean(LocalClientAssertionGenerator.class, Qualifiers.byName(name))
                .map(this::onBlockingExecutor);
        }
        // The local signer is exposed only as a LocalClientAssertionGenerator, so it is not a candidate here
        Optional<ClientAssertionGenerator> blocking = beanContext.findBean(ClientAssertionGenerator.class, Qualifiers.byName(name));
        Optional<ReactiveClientAssertionGenerator> reactive = beanContext.findBean(ReactiveClientAssertionGenerator.class, Qualifiers.byName(name));
        if (blocking.isPresent() && reactive.isPresent()) {
            throw new ConfigurationException("OAuth client '" + name + "' has both a ClientAssertionGenerator (" + blocking.get().getClass().getName()
                + ") and a ReactiveClientAssertionGenerator (" + reactive.get().getClass().getName() + ") annotated @Named(\"" + name
                + "\"). Provide only one of them");
        }
        return blocking.map(this::onBlockingExecutor).or(() -> reactive);
    }

    private void warnOfIgnoredGenerator(String name, BeanDefinition<?> definition) {
        if (clientsWarnedOfIgnoredGenerator.add(name) && LOG.isWarnEnabled()) {
            LOG.warn("Ignoring client assertion generator {} of OAuth client '{}' because {}token.client-assertion.remote-signing-enabled is false; signing with the configured private-key",
                definition.getBeanType().getName(), name, propertyPrefix(name));
        }
    }

    /**
     * @return A generator calling the blocking generator on the blocking executor, and emitting nothing if it returns null
     */
    private ReactiveClientAssertionGenerator onBlockingExecutor(ClientAssertionGenerator generator) {
        Scheduler scheduler = blockingScheduler.get();
        return (clientId, issuerIdentifier) -> Mono.fromCallable(() -> generator.generateAssertion(clientId, issuerIdentifier))
            .subscribeOn(scheduler);
    }

    private Mono<MutableHttpRequest<?>> secureRequestWithClientAssertion(MutableHttpRequest<?> request,
                                                                        OauthClientConfiguration clientConfiguration,
                                                                        ReactiveClientAssertionGenerator clientAssertionGenerator) {
        if (!(request.getBody().orElse(null) instanceof AsMap grant)) {
            return Mono.error(new IllegalStateException("private_key_jwt authentication of OAuth client '" + clientConfiguration.getName()
                + "' requires a token request body implementing AsMap"));
        }
        // A request context may return the same grant to multiple subscribers. Only modify our own copy.
        SecureGrantMap form = new SecureGrantMap();
        form.putAll(grant.toMap());
        if (form.containsKey(SecureGrant.KEY_CLIENT_SECRET)) {
            return Mono.error(new ConfigurationException("OAuth client '" + clientConfiguration.getName()
                + "' cannot combine private_key_jwt with client_secret in the token request body"));
        }
        if (LOG.isTraceEnabled()) {
            LOG.trace("Using private_key_jwt authentication. The client_id, client_assertion and client_assertion_type will be present in the body");
        }
        return Mono.defer(() -> Mono.from(clientAssertionGenerator.generateAssertion(clientConfiguration.getClientId(), resolveIssuerIdentifier(clientConfiguration))))
            .filter(StringUtils::hasText)
            .switchIfEmpty(Mono.error(() -> new IllegalStateException("No client assertion generated for OAuth client '" + clientConfiguration.getName() + "'")))
            .map(assertion -> {
                form.setClientId(clientConfiguration.getClientId());
                form.setClientAssertion(assertion);
                form.setClientAssertionType(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE);
                return request.body(form);
            });
    }

    private static String resolveIssuerIdentifier(OauthClientConfiguration clientConfiguration) {
        Optional<String> issuerIdentifier = clientConfiguration.getOpenid()
            .flatMap(OpenIdClientConfiguration::getIssuerIdentifier);
        Optional<String> audience = clientConfiguration.getToken()
            .flatMap(SecureEndpointConfiguration::getClientAssertion)
            .flatMap(ClientAssertionConfiguration::getAudience);
        String name = clientConfiguration.getName();
        if (issuerIdentifier.isPresent() && audience.isPresent() && !issuerIdentifier.get().equals(audience.get())) {
            throw new ConfigurationException("OAuth client '" + name + "': " + propertyPrefix(name) + "token.client-assertion.audience ["
                + audience.get() + "] differs from the OpenID issuer identifier [" + issuerIdentifier.get() + "] (" + propertyPrefix(name)
                + "openid.issuer-identifier, or openid.issuer). The values are compared exactly: remove audience or make them identical");
        }
        return issuerIdentifier.or(() -> audience)
            .filter(StringUtils::hasText)
            .orElseThrow(() -> new ConfigurationException("OAuth client '" + name + "' uses private_key_jwt but no issuer identifier is configured: configure "
                + propertyPrefix(name) + "openid.issuer-identifier (OpenID Connect) or " + propertyPrefix(name) + "token.client-assertion.audience (OAuth 2.0)"));
    }

    /**
     * Secures the request according to the context's endpoint supported authentication
     * methods.
     *
     * @param request Token endpoint Request
     * @param requestContext The request context
     * @param <G> The token request grant or body
     * @param <R> The token response type
     */
    protected <G, R extends TokenResponse> void secureRequest(@NonNull MutableHttpRequest<G> request,
                                 TokenRequestContext<G, R> requestContext) {
        Set<String> authMethodsSupported = requestContext.getEndpoint().getAuthenticationMethodsSupported();
        if (authMethodsSupported == null) {
            authMethodsSupported = Collections.singleton(AuthenticationMethods.CLIENT_SECRET_BASIC);
        }

        OauthClientConfiguration clientConfiguration = requestContext.getClientConfiguration();
        if (LOG.isTraceEnabled()) {
            LOG.trace("The token endpoint supports [{}] authentication methods", authMethodsSupported);
        }

        if (authMethodsSupported.contains(AuthenticationMethods.CLIENT_SECRET_BASIC)) {
            if (LOG.isTraceEnabled()) {
                LOG.trace("Using client_secret_basic authentication. Adding an Authorization header");
            }
            request.basicAuth(clientConfiguration.getClientId(), clientConfiguration.getClientSecret());
        } else if (authMethodsSupported.contains(AuthenticationMethods.CLIENT_SECRET_POST)) {
            if (LOG.isTraceEnabled()) {
                LOG.trace("Using client_secret_post authentication. The client_id and client_secret will be present in the body");
            }
            request.getBody()
                    .filter(SecureGrant.class::isInstance)
                    .map(SecureGrant.class::cast)
                    .ifPresent(body -> {
                        body.setClientId(clientConfiguration.getClientId());
                        body.setClientSecret(clientConfiguration.getClientSecret());
                    });
        } else {
            String name = clientConfiguration.getName();
            if (authMethodsSupported.contains(AuthenticationMethods.PRIVATE_KEY_JWT)) {
                if (clientsWarnedOfMissingClientAssertion.add(name) && LOG.isWarnEnabled()) {
                    LOG.warn("OAuth client '{}': the token endpoint requires private_key_jwt, but no client assertion is configured. Configure {}token.client-assertion.private-key, or set {}token.client-assertion.remote-signing-enabled and provide a ClientAssertionGenerator bean annotated @Named(\"{}\"). Sending only the client_id",
                        name, propertyPrefix(name), propertyPrefix(name), name);
                }
            } else if (LOG.isTraceEnabled()) {
                LOG.trace("Unsupported or no authentication method. The client_id will be present in the body");
            }
            request.getBody()
                    .filter(SecureGrant.class::isInstance)
                    .map(SecureGrant.class::cast)
                    .ifPresent(body -> body.setClientId(clientConfiguration.getClientId()));
        }
    }

    /**
     * Retrieves a client for the given provider. The returned client never follows redirects.
     *
     * <p>If an {@link HttpClientConfiguration} bean named after the provider exists, or an {@link HttpClient} bean named
     * after the provider is declared, a client is created from the named configuration (or from the default configuration
     * when only the client bean exists) with the load balancer of the service. Otherwise, the default client is returned.</p>
     *
     * @param providerName The provider name
     * @return An HTTP client to use to send the request
     */
    protected HttpClient getClient(String providerName) {
        return tokenClients.computeIfAbsent(providerName, provider -> {
            if (beanContext == null) {
                return defaultClient();
            }
            Optional<HttpClientConfiguration> namedConfiguration = beanContext.findBean(HttpClientConfiguration.class, Qualifiers.byName(provider));
            boolean namedClient = beanContext.containsBean(HttpClient.class, Qualifiers.byName(provider));
            if (namedConfiguration.isEmpty() && !namedClient) {
                return defaultClient();
            }
            if (namedClient && LOG.isWarnEnabled()) {
                LOG.warn("The HttpClient bean named [{}] is not used to call the token endpoint of provider [{}]. A client which never follows redirects is created from the {} configuration instead",
                    provider, provider, namedConfiguration.isPresent() ? "named service" : "default client");
            }
            HttpClientConfiguration configuration = namedConfiguration.orElseGet(this::defaultConfiguration);
            HttpClient client = beanContext.createBean(HttpClient.class, serviceLoadBalancer(provider), new NoRedirectHttpClientConfiguration(configuration));
            createdClients.add(client);
            return client;
        });
    }

    @NonNull
    private HttpClient defaultClient() {
        HttpClient client = defaultTokenClient.get();
        if (ownsDefaultClient) {
            createdClients.add(client);
        }
        return client;
    }

    /**
     * Closes the HTTP clients this bean created. A client supplied by the caller is not closed.
     *
     * @since 5.5.2
     */
    @PreDestroy
    public void close() {
        for (HttpClient client : createdClients) {
            client.close();
        }
        createdClients.clear();
        tokenClients.clear();
    }

    @NonNull
    private HttpClientConfiguration defaultConfiguration() {
        if (defaultClientConfiguration != null) {
            return defaultClientConfiguration;
        }
        return beanContext.getBean(HttpClientConfiguration.class);
    }

    /**
     * Resolves the load balancer of the named service, so that a relative token endpoint url is resolved against
     * {@code micronaut.http.services.<name>.url} as a client named after the provider would.
     */
    @NonNull
    private LoadBalancer serviceLoadBalancer(@NonNull String provider) {
        return beanContext.findBean(LoadBalancerResolver.class)
            .flatMap(resolver -> resolver.resolve(provider))
            .map(LoadBalancer.class::cast)
            .orElseGet(LoadBalancer::empty);
    }
}
