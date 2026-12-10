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
package io.micronaut.security.annotation;

import io.micronaut.aop.Around;
import io.micronaut.context.annotation.AliasFor;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Applies a run-as authentication to intercepted method invocations.
 * <p>
 * The run-as authentication applies only to the annotated method. A synchronous method runs with it until it
 * returns. For a method returning a reactive type, the method body, and the work the returned publisher does when it
 * is subscribed to, asked for more elements or cancelled, run with it, while elements, errors and completion reach
 * the subscriber with the authentication that was current when it subscribed. For a method returning a
 * {@link java.util.concurrent.CompletionStage}, or a Kotlin suspend function, the method body runs with it, while
 * the dependents of the returned stage and the code after a suspend call run with the authentication that was
 * current when the method was called. Code the caller chains after the call therefore runs with the caller's
 * authentication. When the caller has no authentication, that code runs without one. Work that moves to a thread
 * without context propagation does not see the run-as authentication. Cancelling the stage returned to the caller
 * also cancels the method's own stage.
 * <p>
 * When both a class and one of its methods are annotated, the method's annotation is used on its own for that
 * method: members it does not set do not come from the class's annotation. Repeat {@link #name()} on the method
 * when it can be called without an authentication, and {@link #appendRoles()} or {@link #appendAttributes()} when
 * the class sets them to {@code false}. Methods without their own annotation use the class's annotation.
 *
 * @author Sergio del Amo
 * @since 5.1.0
 */
@Around
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Inherited
@Documented
public @interface RunAs {

    /**
     * Alias for {@link #roles()}.
     *
     * @return The roles for the run-as authentication
     * @since 5.1.0
     */
    @AliasFor(member = "roles")
    String[] value() default {};

    /**
     * @return The user name for the run-as authentication, or the current user name when blank
     */
    String name() default "";

    /**
     * @return The roles for the run-as authentication
     */
    @AliasFor(member = "value")
    String[] roles() default {};

    /**
     * @return Whether the supplied roles should be appended to the current authentication roles.
     * @since 5.1.0
     */
    boolean appendRoles() default true;

    /**
     * @return The attributes for the run-as authentication
     */
    Attribute[] attributes() default {};

    /**
     * @return Whether the supplied attributes should be appended to the current authentication attributes.
     * @since 5.1.0
     */
    boolean appendAttributes() default true;

    /**
     * An attribute entry for {@link RunAs}.
     *
     * @since 5.1.0
     */
    @Target({})
    @Retention(RetentionPolicy.RUNTIME)
    @Documented
    @interface Attribute {

        /**
         * @return The authentication attribute key
         * @since 5.1.0
         */
        String key();

        /**
         * @return The authentication attribute value
         * @since 5.1.0
         */
        String value();
    }
}
