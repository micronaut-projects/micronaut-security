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
package io.micronaut.security.token.jwt.signature.jwks;

import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Requires;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.util.StringUtils;
import io.micronaut.core.util.SupplierUtil;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.HttpClientRegistry;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.http.client.LoadBalancerResolver;
import io.micronaut.http.client.ServiceHttpClientConfiguration;
import io.micronaut.http.client.exceptions.HttpClientException;
import io.micronaut.http.client.exceptions.ReadTimeoutException;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.security.token.jwt.config.JwtConfigurationProperties;
import io.micronaut.security.utils.EndpointUrlFailures;
import io.micronaut.security.utils.EndpointUrlUtils;
import io.micronaut.security.utils.NoRedirectHttpClientConfiguration;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;
import reactor.util.context.ContextView;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * Implementation of {@link JwksClient} that uses the Micronaut {@link HttpClient}.
 *
 * <p>
 * If a named service-specific client is configured (i.e. with "micronaut.http.services.foo.*") with a
 * name that matches the name used for security configuration (i.e. "micronaut.security.token.jwt.signatures.jwks.foo.*")
 * then that client will be used for the request. Otherwise, a default client will be used.
 *
 * </p>
 * <p>
 * Neither the default client nor a named service-specific client follows redirects: the settings of the
 * service configuration are copied but {@code micronaut.http.services.foo.follow-redirects} is ignored.
 * </p>
 *  @author Jeremy Grelle
 *  @since 4.5.0
 */
@Singleton
@Requires(beans = HttpClientRegistry.class)
@Requires(property = JwtConfigurationProperties.PREFIX + ".signatures.jwks-client.http-client.enabled", value = StringUtils.TRUE, defaultValue = StringUtils.TRUE)
public class HttpClientJwksClient implements JwksClient {

    private static final Logger LOG = LoggerFactory.getLogger(HttpClientJwksClient.class);

    private final BeanContext beanContext;
    private final HttpClientRegistry<HttpClient> clientRegistry;
    private final Supplier<HttpClient> defaultJwkSetClient;
    private final ConcurrentHashMap<String, HttpClient> jwkSetClients = new ConcurrentHashMap<>();
    private final Set<HttpClient> createdClients = ConcurrentHashMap.newKeySet();

    /**
     *
     * @param beanContext BeanContext
     * @param clientRegistry HTTP Client Registry
     * @param defaultClientConfiguration Default HTTP Client Configuration. Its settings are copied, but the client created from it never follows redirects.
     */
    public HttpClientJwksClient(BeanContext beanContext, HttpClientRegistry<HttpClient> clientRegistry, HttpClientConfiguration defaultClientConfiguration) {
        this.beanContext = beanContext;
        this.clientRegistry = clientRegistry;
        this.defaultJwkSetClient = SupplierUtil.memoized(() -> track(beanContext.createBean(HttpClient.class, LoadBalancer.empty(), new NoRedirectHttpClientConfiguration(defaultClientConfiguration))));
    }

    @Override
    @SingleResult
    public Publisher<String> load(@Nullable String providerName, @NonNull String url) throws HttpClientException {
        return Mono.deferContextual(ctx -> Mono.from(getClient(providerName).retrieve(url))
            // a failure which is not an HttpClientException is signalled to the caller unchanged: log what to fix when the url causes it
            .doOnError(throwable -> !(throwable instanceof HttpClientException), throwable -> logInvalidUrlHint(throwable, providerName, url))
            .onErrorResume(HttpClientException.class, throwable -> {
                logClientFailure(throwable, ctx, providerName, url);
                return Mono.empty();
            }));
    }

    /**
     * Logs what to fix when the url causes a failure which is signalled to the caller.
     *
     * @param throwable The failure, which is not an {@link HttpClientException}
     * @param providerName The provider name
     * @param url The JWKS url
     */
    private void logInvalidUrlHint(Throwable throwable, @Nullable String providerName, String url) {
        String message = invalidUrlMessage(throwable, providerName, url);
        if (message != null && LOG.isWarnEnabled()) {
            LOG.warn(message);
        }
    }

    /**
     * Logs a failure of the HTTP client, which results in an empty JWK Set.
     *
     * @param throwable The failure of the HTTP client
     * @param ctx The Reactor context, which tells whether the token was already verified
     * @param providerName The provider name
     * @param url The JWKS url
     */
    private void logClientFailure(HttpClientException throwable, ContextView ctx, @Nullable String providerName, String url) {
        if (throwable instanceof ReadTimeoutException && alreadyVerified(ctx)) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Read timeout loading JWK from {} (ignored because token already verified)", EndpointUrlUtils.sanitize(url), throwable);
            }
            return;
        }
        if (!LOG.isErrorEnabled()) {
            return;
        }
        String message = invalidUrlMessage(throwable, providerName, url);
        if (message == null) {
            LOG.error("Exception loading JWK from " + EndpointUrlUtils.sanitize(url), throwable);
        } else if (EndpointUrlFailures.isSafeToShow(throwable, url)) {
            LOG.error(message, throwable);
        } else {
            // the message of the failure could echo a part of the url which the hint hides
            LOG.error(message);
        }
    }

    /**
     * A JWKS url which is not an absolute {@code http} or {@code https} url makes the HTTP client fail with an exception
     * which does not name the url, for example {@code NoAvailableServiceException: No available services for ID: Load
     * balancer contains no servers}. This method describes such a failure, for the log; the failure itself is not changed.
     * Any other failure, such as a connection failure to an absolute url, or a failure while a relative url is resolved
     * against a named service, is not described.
     *
     * @param error The failure of the JWKS request
     * @param providerName The provider name
     * @param url The JWKS url
     * @return A message which names the url, or {@code null} if the failure is not caused by the url
     */
    @Nullable
    private String invalidUrlMessage(Throwable error, @Nullable String providerName, String url) {
        boolean causedByUrl;
        try {
            causedByUrl = EndpointUrlFailures.isCausedByUrl(error, url, () -> relativeUrlResolvable(providerName));
        } catch (RuntimeException classificationFailure) {
            LOG.debug("Could not tell whether the JWKS request failed because of the JWKS url", classificationFailure);
            return null;
        }
        if (!causedByUrl) {
            return null;
        }
        StringBuilder sb = new StringBuilder("Invalid JWKS URL [").append(EndpointUrlUtils.sanitize(url)).append(']');
        if (providerName != null) {
            sb.append(" for provider [").append(EndpointUrlUtils.printable(providerName)).append(']');
        }
        sb.append(": it is not an absolute http or https URL. ").append(EndpointUrlUtils.advice(url));
        // a value such as example.com/keys would be resolved to the path /example.com/keys of the service
        if (providerName != null && url.startsWith("/")) {
            sb.append(", or configure micronaut.http.services.").append(EndpointUrlUtils.printable(providerName)).append(".url if the value is meant as a relative path");
        }
        return sb.append('.').toString();
    }

    /**
     * A subclass may override {@link #getClient(String)} and resolve a relative url in another way. A url without a scheme
     * is not reported either when a service configuration or an {@link HttpClient} bean is named after the provider.
     */
    private boolean relativeUrlResolvable(@Nullable String providerName) {
        return getClass() != HttpClientJwksClient.class
            || (providerName != null
                && (beanContext.findBean(ServiceHttpClientConfiguration.class, Qualifiers.byName(providerName)).isPresent()
                    || beanContext.containsBean(HttpClient.class, Qualifiers.byName(providerName))));
    }

    private static boolean alreadyVerified(ContextView ctx) {
        if (ctx != null && ctx.hasKey(JwksClientReactorContext.class)) {
            JwksClientReactorContext reactorContext = ctx.get(JwksClientReactorContext.class);
            return reactorContext.isTokenVerified();
        }
        return false;
    }

    /**
     * Retrieves an HTTP client for the given provider.
     *
     * @param providerName The provider name
     * @return An HTTP client to use to send the JWKS request
     */
    protected HttpClient getClient(@Nullable String providerName) {
        if (providerName == null) {
            return defaultJwkSetClient.get();
        }
        return jwkSetClients.computeIfAbsent(providerName, provider ->
            beanContext.findBean(ServiceHttpClientConfiguration.class, Qualifiers.byName(provider))
                .map(serviceConfig -> track(beanContext.createBean(HttpClient.class, serviceLoadBalancer(provider), new NoRedirectHttpClientConfiguration(serviceConfig))))
                .orElseGet(defaultJwkSetClient));
    }

    /**
     * Resolves the load balancer of the named service, so that a relative JWKS url is resolved against
     * {@code micronaut.http.services.<name>.url} as it was when the registry client was used.
     */
    @NonNull
    private LoadBalancer serviceLoadBalancer(@NonNull String provider) {
        return beanContext.findBean(LoadBalancerResolver.class)
            .flatMap(resolver -> resolver.resolve(provider))
            .map(LoadBalancer.class::cast)
            .orElseGet(LoadBalancer::empty);
    }

    private HttpClient track(HttpClient client) {
        createdClients.add(client);
        return client;
    }

    /**
     * Closes the HTTP clients this bean created.
     *
     * @since 5.5.2
     */
    @PreDestroy
    public void close() {
        for (HttpClient client : createdClients) {
            client.close();
        }
        createdClients.clear();
        jwkSetClients.clear();
    }
}
