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
package io.micronaut.security.authentication;

import io.micronaut.aop.InterceptorBean;
import io.micronaut.aop.InterceptedMethod;
import io.micronaut.aop.MethodInterceptor;
import io.micronaut.aop.MethodInvocationContext;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.annotation.AnnotationMetadata;
import io.micronaut.core.annotation.AnnotationValue;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.convert.ConversionService;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.inject.annotation.AnnotationMetadataHierarchy;
import io.micronaut.security.annotation.RunAs;
import io.micronaut.security.context.SecurityContextHolder;
import io.micronaut.security.context.ServerRequestContextSecurityContextSupplier;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.function.Supplier;

/**
 * Intercepts {@link RunAs} and temporarily replaces the current security context
 * authentication for the intercepted invocation.
 * <p>
 * The run-as authentication is scoped to the annotated method. For a synchronous method it is bound while the
 * method runs. For a method returning a {@link Publisher}, it is bound while the method runs and while the
 * returned publisher is subscribed to, requested from or cancelled, and every signal reaches the subscriber with
 * the context bound where it subscribed (see {@link RunAsPublisher}). For a method returning a
 * {@link CompletionStage}, including a Kotlin suspend function, it is bound while the method runs, and the
 * returned stage completes with the context bound when the method was called, so its dependents run as the
 * caller. Cancelling the returned stage, or completing it before the method's stage completes, for example with
 * {@code orTimeout}, is forwarded to the method's stage with the run-as context bound.
 * <p>
 * When both the class and the method are annotated, the method's {@link RunAs} is used on its own: members it does
 * not set do not come from the class's annotation.
 */
@Internal
@InterceptorBean(RunAs.class)
final class RunAsInterceptor implements MethodInterceptor<Object, Object> {
    private static final String MEMBER_ATTRIBUTES = "attributes";
    private static final String MEMBER_APPEND_ATTRIBUTES = "appendAttributes";
    private static final String MEMBER_APPEND_ROLES = "appendRoles";
    private static final String MEMBER_KEY = "key";
    private static final String MEMBER_NAME = "name";
    private static final String MEMBER_ROLES = "roles";
    private static final String MEMBER_VALUE = "value";
    private static final String EXPRESSION_PREFIX = "#{";
    private static final String MINIMUM_CORE = "Upgrade Micronaut Core to 5.2.26 or later.";

    @Override
    @Nullable
    public Object intercept(MethodInvocationContext<Object, Object> context) {
        return intercept(context, authentication(context));
    }

    private static Object intercept(MethodInvocationContext<Object, Object> context, Authentication runAs) {
        InterceptedMethod interceptedMethod = InterceptedMethod.of(context, ConversionService.SHARED);
        try {
            return switch (interceptedMethod.resultType()) {
                case PUBLISHER -> interceptedMethod.handleResult(
                    interceptPublisher(interceptedMethod, runAs)
                );
                case COMPLETION_STAGE -> interceptedMethod.handleResult(
                    interceptCompletionStage(interceptedMethod, runAs)
                );
                case SYNCHRONOUS -> interceptSynchronous(context, runAs);
            };
        } catch (Exception e) {
            return interceptedMethod.handleException(e);
        }
    }

    /**
     * Builds the run-as authentication for an invocation. Package-private for tests.
     *
     * @param context The method invocation context
     * @return The run-as authentication
     */
    static Authentication authentication(MethodInvocationContext<Object, Object> context) {
        Authentication previousAuthentication = SecurityContextHolder.getSecurityContext().getAuthentication();
        AnnotationMetadata metadata = runAsMetadata(context);
        String name = metadata.stringValue(RunAs.class, MEMBER_NAME).orElse("");
        rejectUnevaluatedExpression(context, MEMBER_NAME, name);
        if (name.isBlank() && previousAuthentication == null) {
            throw new ConfigurationException("@RunAs name cannot be blank on " + describe(context)
                + " when there is no current authentication. Set name on the method's @RunAs: a method-level @RunAs"
                + " does not use the name of the class-level @RunAs.");
        }
        String[] roles = metadata.stringValues(RunAs.class, MEMBER_ROLES);
        for (String role : roles) {
            if (role.isBlank()) {
                throw new ConfigurationException("@RunAs roles cannot contain blank values on " + describe(context));
            }
            rejectUnevaluatedExpression(context, MEMBER_ROLES, role);
        }
        List<String> roleList = List.of(roles);
        Map<String, Object> attributes = new LinkedHashMap<>();
        boolean appendAttributes = metadata.booleanValue(RunAs.class, MEMBER_APPEND_ATTRIBUTES).orElse(true);
        boolean appendRoles = metadata.booleanValue(RunAs.class, MEMBER_APPEND_ROLES).orElse(true);
        metadata.findAnnotation(RunAs.class).ifPresent(annotation -> {
            for (AnnotationValue<?> attribute : annotation.getAnnotations(MEMBER_ATTRIBUTES)) {
                String key = attribute.stringValue(MEMBER_KEY).orElse("");
                String value = attribute.stringValue(MEMBER_VALUE).orElse("");
                if (key.isBlank()) {
                    throw new ConfigurationException("@RunAs attribute keys cannot be blank on " + describe(context));
                }
                attributes.put(key, value);
            }
        });
        Authentication runAs = previousAuthentication == null ? Authentication.build(name) : previousAuthentication;
        if (!name.isBlank()) {
            runAs = runAs.withUsername(name);
        }
        runAs = runAs.withRoles(roleList, appendRoles);
        return runAs.withAttributes(attributes, appendAttributes);
    }

    /**
     * Rejects a resolved value that still holds an expression. A Micronaut Core older than 5.2.26 can leave an
     * expression of a method-level {@link RunAs} unevaluated, so the method would run as the literal expression text.
     *
     * @param context The method invocation context
     * @param member The member of {@link RunAs} the value comes from
     * @param value The resolved value
     */
    private static void rejectUnevaluatedExpression(MethodInvocationContext<Object, Object> context,
                                                    String member,
                                                    String value) {
        if (value.contains(EXPRESSION_PREFIX)) {
            throw new ConfigurationException("@RunAs " + member + " on " + describe(context)
                + " holds an expression that was not evaluated. " + MINIMUM_CORE);
        }
    }

    /**
     * Returns the metadata to read {@link RunAs} from. The metadata of an intercepted method combines the method's
     * annotations with the class's, so a member the method does not set would come from the class's annotation, and
     * the roles of both would be concatenated. When the method declares {@link RunAs}, directly or through a
     * stereotype, only the method's metadata is used. Without a class layer, the metadata is read whole: it then
     * holds only the class's annotations, and the class's declared metadata would lose the members a class-level
     * {@link RunAs} takes from a {@link RunAs} on a superclass.
     * <p>
     * A Micronaut Core older than 5.2.26 can return the combined metadata as the declared metadata of a method whose
     * annotations hold placeholders. When both the method and the class declare {@link RunAs}, the method's
     * annotation then cannot be read on its own, and the invocation is rejected rather than run with both.
     *
     * @param context The method invocation context
     * @return The metadata declaring the {@link RunAs} that applies to the method
     */
    private static AnnotationMetadata runAsMetadata(MethodInvocationContext<Object, Object> context) {
        AnnotationMetadata metadata = context.getAnnotationMetadata();
        if (metadata.getTargetAnnotationMetadata() instanceof AnnotationMetadataHierarchy hierarchy) {
            AnnotationMetadata methodMetadata = metadata.getDeclaredMetadata();
            if (methodMetadata == metadata
                && hierarchy.getDeclaredMetadata().hasStereotype(RunAs.class)
                && hierarchy.getRootMetadata().hasStereotype(RunAs.class)) {
                throw new ConfigurationException("@RunAs on both " + describe(context)
                    + " and its class cannot be applied: the method's annotation cannot be read without the class's. "
                    + MINIMUM_CORE);
            }
            if (methodMetadata.hasStereotype(RunAs.class)) {
                return methodMetadata;
            }
        }
        return metadata;
    }

    private static String describe(MethodInvocationContext<Object, Object> context) {
        return context.getDeclaringType().getName() + "#" + context.getMethodName();
    }

    @Nullable
    private static Object interceptSynchronous(MethodInvocationContext<Object, Object> context,
                                               Authentication runAs) {
        PropagatedContext propagatedContext = withRunAs(runAs);
        return ServerRequestContextSecurityContextSupplier.withSecurityContext(
            propagatedContext,
            context::proceed
        );
    }

    private static Publisher<?> interceptPublisher(InterceptedMethod interceptedMethod,
                                                   Authentication runAs) {
        PropagatedContext propagatedContext = withRunAs(runAs);
        Publisher<?> publisher = ServerRequestContextSecurityContextSupplier.withSecurityContext(
            propagatedContext,
            (Supplier<Publisher<?>>) interceptedMethod::interceptResultAsPublisher
        );
        return new RunAsPublisher<>(publisher, propagatedContext);
    }

    private static CompletionStage<?> interceptCompletionStage(InterceptedMethod interceptedMethod,
                                                              Authentication runAs) {
        // The caller's context, captured outside the run-as scope: the returned stage completes in it, so
        // dependents the caller chains run as the caller. An empty context clears a run-as context bound on the
        // completing thread.
        PropagatedContext callerContext = PropagatedContext.getOrEmpty();
        PropagatedContext propagatedContext = withRunAs(runAs);
        CompletionStage<?> completionStage = ServerRequestContextSecurityContextSupplier.withSecurityContext(
            propagatedContext,
            interceptedMethod::interceptResultAsCompletionStage
        );
        CompletableFuture<Object> result = new CompletableFuture<>();
        completionStage.whenComplete((value, throwable) ->
            callerContext.propagate(() -> complete(result, value, throwable))
        );
        result.whenComplete((value, throwable) ->
            forwardCompletion(completionStage, propagatedContext, result, value, throwable)
        );
        return result;
    }

    private static void complete(CompletableFuture<Object> result, @Nullable Object value, @Nullable Throwable throwable) {
        if (throwable == null) {
            result.complete(value);
        } else {
            result.completeExceptionally(throwable);
        }
    }

    /**
     * Forwards to the method's stage a completion of the returned future that did not come from the method's stage,
     * for example {@code cancel}, {@code orTimeout} or {@code completeExceptionally} called by the caller, as when
     * the method's stage itself was returned. It runs with the run-as context bound, so callbacks the method attached
     * to its own stage keep running as the run-as authentication, and the scope closes before this method returns.
     * When the returned future was completed by the method's stage, that stage is already done and nothing is
     * forwarded, so the two futures never complete each other in a loop.
     *
     * @param completionStage The stage returned by the method
     * @param runAsContext The propagated context carrying the run-as authentication
     * @param result The future returned to the caller, already completed
     * @param value The value the returned future completed with
     * @param throwable The exception the returned future completed with
     */
    @SuppressWarnings("unchecked")
    private static void forwardCompletion(CompletionStage<?> completionStage,
                                          PropagatedContext runAsContext,
                                          CompletableFuture<Object> result,
                                          @Nullable Object value,
                                          @Nullable Throwable throwable) {
        CompletableFuture<Object> methodFuture;
        try {
            // For a stage that is not a CompletableFuture, this can be a copy: forwarding is then best effort.
            methodFuture = (CompletableFuture<Object>) completionStage.toCompletableFuture();
        } catch (UnsupportedOperationException e) {
            // The stage cannot be completed from outside, so there is nothing to forward to.
            return;
        }
        if (methodFuture.isDone()) {
            return;
        }
        runAsContext.propagate(() -> {
            if (result.isCancelled()) {
                methodFuture.cancel(false);
            } else if (throwable != null) {
                methodFuture.completeExceptionally(throwable);
            } else {
                methodFuture.complete(value);
            }
        });
    }

    private static PropagatedContext withRunAs(Authentication runAs) {
        return ServerRequestContextSecurityContextSupplier.withAuthentication(runAs);
    }
}
