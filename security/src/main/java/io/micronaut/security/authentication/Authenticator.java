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
package io.micronaut.security.authentication;

import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Requires;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import io.micronaut.core.annotation.Blocking;
import io.micronaut.core.order.OrderUtil;
import io.micronaut.core.util.CollectionUtils;
import io.micronaut.core.util.StringUtils;
import io.micronaut.inject.BeanDefinition;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.security.authentication.provider.AuthenticationProvider;
import io.micronaut.security.authentication.provider.ExecutorAuthenticationProvider;
import io.micronaut.security.authentication.provider.ReactiveAuthenticationProvider;
import io.micronaut.security.config.AuthenticationStrategy;
import io.micronaut.security.config.SecurityConfiguration;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.Exceptions;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * An Authenticator operates on several {@link ReactiveAuthenticationProvider} instances returning the first
 * authenticated {@link AuthenticationResponse}.
 *
 * <p>Providers are evaluated one at a time in {@link io.micronaut.core.order.Ordered} precedence order. With the default
 * {@link AuthenticationStrategy#ANY} strategy the response of the highest precedence provider that authenticates the
 * request wins, regardless of how fast lower precedence providers answer, and lower precedence providers are not
 * subscribed to once a provider has authenticated the request.</p>
 *
 * @author Sergio del Amo
 * @author Graeme Rocher
 * @since 1.0
 * @param <T> Request Context Type
 */
@Requires(condition = AuthenticatorCondition.class)
@Singleton
public class Authenticator<T> {
    private static final Logger LOG = LoggerFactory.getLogger(Authenticator.class);
    private static final String AUTHENTICATE_METHOD_NAME = "authenticate";
    @SuppressWarnings("unchecked")
    private static final Flux<AuthenticationResponse>[] EMPTY_FLUX_ARRAY = new Flux[0];

    private final List<ReactiveAuthenticationProvider<T, ?, ?>> reactiveAuthenticationProviders;
    private final BeanContext beanContext;

    private final List<AuthenticationProvider<T, ?, ?>> imperativeAuthenticationProviders;
    private final SecurityConfiguration securityConfiguration;

    private final Map<String, Scheduler> executeNameToScheduler = new ConcurrentHashMap<>();

    private final Map<Class<?>, Boolean> blockingAnnotatedProviderClasses = new ConcurrentHashMap<>();

    /**
     * @param beanContext Bean Context
     * @param reactiveAuthenticationProviders A list of available Reactive authentication providers
     * @param authenticationProviders A list of available imperative authentication providers
     * @param securityConfiguration The security configuration
     */
    public Authenticator(BeanContext beanContext,
                         List<ReactiveAuthenticationProvider<T, ?, ?>> reactiveAuthenticationProviders,
                         List<AuthenticationProvider<T, ?, ?>> authenticationProviders,
                         SecurityConfiguration securityConfiguration) {
        this.beanContext = beanContext;
        this.reactiveAuthenticationProviders = reactiveAuthenticationProviders;
        this.securityConfiguration = securityConfiguration;
        this.imperativeAuthenticationProviders = authenticationProviders;
    }

    /**
     * Authenticates the user with the provided credentials.
     *
     * @param requestContext           The HTTP request
     * @param authenticationRequest Represents a request to authenticate.
     * @return A publisher that emits {@link AuthenticationResponse} objects
     */
    public Publisher<AuthenticationResponse> authenticate(T requestContext, AuthenticationRequest<?, ?> authenticationRequest) {
        if (CollectionUtils.isEmpty(reactiveAuthenticationProviders) && CollectionUtils.isEmpty(imperativeAuthenticationProviders)) {
            return Mono.empty();
        }
        logProviders("Imperative authentication providers", imperativeAuthenticationProviders);
        logProviders("Reactive authentication providers", reactiveAuthenticationProviders);
        if (CollectionUtils.isEmpty(reactiveAuthenticationProviders) && imperativeAuthenticationProviders != null && !anyImperativeAuthenticationProviderIsBlocking()) {
            return Mono.just(authenticate(requestContext, authenticationRequest, imperativeAuthenticationProviders, securityConfiguration));
        }
        return authenticate(requestContext, authenticationRequest, everyProviderSorted());
    }

    private static void logProviders(String description, @Nullable List<?> providers) {
        if (LOG.isDebugEnabled() && providers != null) {
            LOG.debug("{}: {}", description, providers.stream()
                    .map(provider -> provider.getClass().getName())
                    .collect(Collectors.joining(", ")));
        }
    }

    /**
     *
     * @return Whether any of the authentication provider is blocking
     */
    private boolean anyImperativeAuthenticationProviderIsBlocking() {
        return imperativeAuthenticationProviders.stream().anyMatch(this::isImperativeAuthenticationProviderIsBlocking);
    }

    /**
     * Returns {@code true} if the authentication provider is an {@link ExecutorAuthenticationProvider}, whatever the
     * executor it names via {@link ExecutorAuthenticationProvider#getExecutorName()}, or if its {@code authenticate}
     * method or its class is annotated with {@link Blocking}. Such providers declare that they block, so they are never
     * invoked on the thread that subscribes to the authentication publisher (for example the Netty event loop). Executor
     * providers are subscribed on the executor they name; {@link Blocking} providers on the {@code blocking} executor.
     * <p>
     * The {@link Blocking} annotation is read from the compile-time bean definition metadata, so it is only honoured for
     * providers created by the bean context (not for instances registered at runtime or constructed by hand).
     * @param authenticationProvider An authentication provider
     * @return Whether the authentication provider is blocking.
     */
    protected boolean isImperativeAuthenticationProviderIsBlocking(AuthenticationProvider<?, ?, ?> authenticationProvider) {
        return authenticationProvider instanceof ExecutorAuthenticationProvider || isAnnotatedBlocking(authenticationProvider);
    }

    private boolean isAnnotatedBlocking(@NonNull AuthenticationProvider<?, ?, ?> authenticationProvider) {
        if (beanContext == null) {
            return false;
        }
        return blockingAnnotatedProviderClasses.computeIfAbsent(authenticationProvider.getClass(), this::isAnnotatedBlocking);
    }

    /**
     * Inspects the bean definitions of the given provider class, without reflection: {@code authenticate} is
     * {@link io.micronaut.context.annotation.Executable} on {@link AuthenticationProvider}, so every implementation's
     * {@code authenticate} method is available as an {@link io.micronaut.inject.ExecutableMethod} with its annotations.
     * @param providerClass The authentication provider class
     * @return Whether the class, or any of its {@code authenticate} methods, is annotated with {@link Blocking}
     */
    private boolean isAnnotatedBlocking(@NonNull Class<?> providerClass) {
        return beanContext.getBeanDefinitions(providerClass).stream().anyMatch(Authenticator::isAnnotatedBlocking);
    }

    private static boolean isAnnotatedBlocking(@NonNull BeanDefinition<?> definition) {
        return definition.getAnnotationMetadata().hasAnnotation(Blocking.class)
            || definition.findPossibleMethods(AUTHENTICATE_METHOD_NAME).anyMatch(method -> method.hasAnnotation(Blocking.class));
    }

    @NonNull
    private AuthenticationResponse authenticate(@NonNull T requestContext,
                                                @NonNull AuthenticationRequest<?, ?> authenticationRequest,
                                                @NonNull List<AuthenticationProvider<T, ?, ?>> authenticationProviders,
                                                @Nullable SecurityConfiguration securityConfiguration) {
        if (securityConfiguration != null && securityConfiguration.getAuthenticationProviderStrategy() == AuthenticationStrategy.ALL) {
            return authenticateAll(requestContext, authenticationRequest, authenticationProviders);
        }
        AuthenticationResponse firstFailure = null;
        for (AuthenticationProvider<T, ?, ?> provider : authenticationProviders) {
            AuthenticationResponse response = authenticationResponse(provider, requestContext, authenticationRequest);
            if (response.isAuthenticated()) {
                return response;
            }
            if (firstFailure == null) {
                firstFailure = response;
            }
        }
        return firstFailure != null ? firstFailure : AuthenticationResponse.failure();
    }

    @NonNull
    private AuthenticationResponse authenticateAll(@NonNull T requestContext,
                                                   @NonNull AuthenticationRequest<?, ?> authenticationRequest,
                                                   @NonNull List<AuthenticationProvider<T, ?, ?>> authenticationProviders) {
        List<AuthenticationResponse> authenticationResponses = authenticationProviders.stream()
                        .map(provider -> authenticationResponse(provider, requestContext, authenticationRequest))
                        .toList();
        if (CollectionUtils.isEmpty(authenticationResponses)) {
            return AuthenticationResponse.failure();
        }
        return authenticationResponses.stream().allMatch(AuthenticationResponse::isAuthenticated)
                ? authenticationResponses.get(0)
                : AuthenticationResponse.failure();
    }

    private List<ReactiveAuthenticationProvider<T, ?, ?>> everyProviderSorted() {
        List<ReactiveAuthenticationProvider<T, ?, ?>> providers = new ArrayList<>(reactiveAuthenticationProviders);
        if (beanContext != null) {
            providers.addAll(imperativeAuthenticationProviders.stream()
                    .map(imperativeAuthenticationProvider -> {
                        if (imperativeAuthenticationProvider instanceof ExecutorAuthenticationProvider<?, ?, ?> ap) {
                            return new AuthenticationProviderAdapter<>(imperativeAuthenticationProvider, schedulerFor(ap));
                        } else if (isAnnotatedBlocking(imperativeAuthenticationProvider)) {
                            return new AuthenticationProviderAdapter<>(imperativeAuthenticationProvider, schedulerFor(imperativeAuthenticationProvider, TaskExecutors.BLOCKING));
                        } else {
                            return new AuthenticationProviderAdapter<>(imperativeAuthenticationProvider);
                        }
                    }).toList());
        }
        OrderUtil.sort(providers);
        return providers;
    }

    /**
     * Resolves the {@link Scheduler} on which an {@link ExecutorAuthenticationProvider} is subscribed. A blocking
     * provider must never run on the subscribing thread, so when no {@link ExecutorService} bean matches the executor
     * name the provider declares, the {@link TaskExecutors#BLOCKING} executor is used instead and a warning is logged.
     * @param authenticationProvider An executor authentication provider
     * @return The scheduler backed by the executor the provider names, or by the blocking executor as a fallback
     */
    @NonNull
    private Scheduler schedulerFor(@NonNull ExecutorAuthenticationProvider<?, ?, ?> authenticationProvider) {
        return schedulerFor(authenticationProvider, authenticationProvider.getExecutorName());
    }

    @NonNull
    private Scheduler schedulerFor(@NonNull AuthenticationProvider<?, ?, ?> authenticationProvider, @Nullable String executorName) {
        if (StringUtils.isEmpty(executorName)) {
            executorName = TaskExecutors.BLOCKING;
        }
        return executeNameToScheduler.computeIfAbsent(executorName, name -> findScheduler(name).orElseGet(() -> {
            LOG.warn("No ExecutorService bean named '{}' found for authentication provider {}. Falling back to the '{}' executor so that the blocking provider does not run on the event loop.",
                name, authenticationProvider.getClass().getName(), TaskExecutors.BLOCKING);
            return findScheduler(TaskExecutors.BLOCKING).orElseGet(Schedulers::boundedElastic);
        }));
    }

    @NonNull
    private Optional<Scheduler> findScheduler(@NonNull String executorName) {
        return beanContext.findBean(ExecutorService.class, Qualifiers.byName(executorName))
                .map(Schedulers::fromExecutorService);
    }

    private Publisher<AuthenticationResponse> authenticate(T request,
                                                           AuthenticationRequest authenticationRequest,
                                                           List<ReactiveAuthenticationProvider<T, ?, ?>> providers) {
        if (providers == null) {
            return Flux.empty();
        }
        logProviders("Authentication providers in provider order", providers);
        if (securityConfiguration != null && securityConfiguration.getAuthenticationProviderStrategy() == AuthenticationStrategy.ALL) {

            return Flux.concatDelayError(
                            providers.stream()
                            .map(provider ->
                                Flux.defer(() -> provider.authenticate(request, authenticationRequest))
                                        .switchMap(rsp -> Authenticator.handleResponse((AuthenticationResponse) rsp))
                                        .switchIfEmpty(Flux.error(() -> new AuthenticationException("Provider did not respond. Authentication rejected")))
                            )
                            .toList()
                    .toArray(EMPTY_FLUX_ARRAY))
                    .collectList()
                    .filter(responses -> !responses.isEmpty())
                    .map(responses -> responses.get(0))
                    .onErrorResume(t -> Mono.just(authenticationResponseForThrowable(t)))
                    .flux();
        }
        return authenticateAny(request, authenticationRequest, providers);
    }

    /**
     * Providers are subscribed to one at a time in precedence order, so the highest precedence provider that
     * authenticates the request wins and lower precedence providers are not subscribed to once one has. Failures are
     * recorded by provider index and, when no provider succeeds, the failure of the first provider in provider order is
     * returned. This mirrors the imperative ANY path.
     * The failures are held per subscription, so subscribing again never observes the failures of an earlier attempt.
     * Each provider is invoked inside a defer so that a provider which throws instead of returning a publisher is
     * recorded as a failure as well.
     * @param request The request context
     * @param authenticationRequest The authentication request
     * @param providers The providers, in provider order
     * @return The first successful response or, if every provider fails, the failure of the first provider. Empty when
     * no provider succeeds and none reports a failure, because every provider completed without emitting a response
     */
    private Flux<AuthenticationResponse> authenticateAny(T request,
                                                         AuthenticationRequest authenticationRequest,
                                                         List<ReactiveAuthenticationProvider<T, ?, ?>> providers) {
        return Flux.defer(() -> {
            AtomicReferenceArray<AuthenticationResponse> failures = new AtomicReferenceArray<>(providers.size());
            List<Flux<AuthenticationResponse>> attempts = IntStream.range(0, providers.size())
                    .mapToObj(index -> attempt(providers.get(index), request, authenticationRequest,
                            failure -> failures.set(index, failure)))
                    .toList();
            return Flux.concat(attempts)
                    .take(1)
                    .switchIfEmpty(Mono.fromSupplier(() -> firstFailure(failures)));
        });
    }

    /**
     * Authenticates with a single provider for the ANY strategy.
     * @param provider The provider
     * @param request The request context
     * @param authenticationRequest The authentication request
     * @param failureRecorder Receives the failure when the provider does not authenticate the user
     * @return The successful response, or an empty publisher once the failure has been recorded
     */
    private Flux<AuthenticationResponse> attempt(ReactiveAuthenticationProvider<T, ?, ?> provider,
                                                 T request,
                                                 AuthenticationRequest authenticationRequest,
                                                 Consumer<AuthenticationResponse> failureRecorder) {
        return Flux.defer(() -> responses(provider, request, authenticationRequest))
                .switchMap(Authenticator::handleResponse)
                .onErrorResume(t -> {
                    failureRecorder.accept(failedResponseForThrowable(t));
                    return Flux.empty();
                });
    }

    @SuppressWarnings("unchecked")
    private Publisher<AuthenticationResponse> responses(ReactiveAuthenticationProvider<T, ?, ?> provider,
                                                        T request,
                                                        AuthenticationRequest authenticationRequest) {
        return provider.authenticate(request, authenticationRequest);
    }

    @Nullable
    private static AuthenticationResponse firstFailure(@NonNull AtomicReferenceArray<AuthenticationResponse> failures) {
        for (int i = 0; i < failures.length(); i++) {
            AuthenticationResponse failure = failures.get(i);
            if (failure != null) {
                return failure;
            }
        }
        return null;
    }

    /**
     * Converts a throwable raised by a provider into an {@link AuthenticationResponse}, on the imperative path and on
     * the reactive path of the ANY strategy. The reactive path of the ALL strategy uses
     * {@link #authenticationResponseForThrowable(Throwable)} instead. An {@link AuthenticationException} is a deliberate rejection, so its response, or failing that
     * its message, is returned. Any other throwable is an unexpected error: it is logged and answered with a failure
     * that does not carry the throwable's message, because that message can reach the client in the HTTP response.
     * @param t Throwable raised by a provider
     * @return The failed authentication response
     */
    @NonNull
    private static AuthenticationResponse failedResponseForThrowable(@NonNull Throwable t) {
        if (t instanceof AuthenticationException authenticationException) {
            AuthenticationResponse response = authenticationException.getResponse();
            return response != null ? response : new AuthenticationFailed(authenticationException.getMessage());
        }
        LOG.error("An authentication provider failed with an unexpected error. Authentication rejected", t);
        return AuthenticationResponse.failure();
    }

    private static Mono<AuthenticationResponse> handleResponse(AuthenticationResponse response) {
        if (response.isAuthenticated()) {
            return Mono.just(response);
        } else {
            return Mono.error(new AuthenticationException(response));
        }
    }

    @NonNull
    private AuthenticationResponse authenticationResponse(@NonNull AuthenticationProvider<T, ?, ?> provider,
                                                          @NonNull T requestContext,
                                                          @NonNull AuthenticationRequest authenticationRequest) {
        try {
            return provider.authenticate(requestContext, authenticationRequest);
        } catch (Exception t) {
            return failedResponseForThrowable(t);
        }
    }

    @NonNull
    private static AuthenticationResponse authenticationResponseForThrowable(Throwable t) {
        if (Exceptions.isMultiple(t)) {
            List<Throwable> exceptions = Exceptions.unwrapMultiple(t);
            return new AuthenticationFailed(exceptions.get(exceptions.size() - 1).getMessage());
        }
        return new AuthenticationFailed(t.getMessage());
    }

}
