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

import io.micronaut.aop.MethodInvocationContext;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.annotation.AnnotationMetadata;
import io.micronaut.core.annotation.AnnotationMetadataDelegate;
import io.micronaut.inject.annotation.AnnotationMetadataHierarchy;
import io.micronaut.security.annotation.RunAs;
import io.micronaut.security.context.SecurityContextHolder;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests how {@link RunAsInterceptor} rejects invocations that an older Micronaut Core cannot resolve. The metadata
 * shape of an older Core is reproduced by wrapping the metadata of the current Core so that its declared metadata is
 * the combined metadata, as the placeholder wrapper of Micronaut Core 5.2.20 does.
 */
class RunAsCoreCompatibilityTest {

    private static final String SPEC_NAME = "RunAsCoreCompatibilityTest";
    private static final String METHOD_LEVEL = "methodLevel";

    // A context per test gives every test fresh singletons, so the invocation counter starts at zero.
    private ApplicationContext context;

    @BeforeEach
    void startContext() {
        context = ApplicationContext.run(Map.of(
            "spec.name", SPEC_NAME,
            "runas.literal-name", "#{ #username }",
            "runas.literal-role", "#{ 'ROLE_X' }"
        ));
    }

    @AfterEach
    void stopContext() {
        context.close();
    }

    @Test
    void unevaluatedExpressionInNameIsRejected() {
        LiteralExpressionService service = context.getBean(LiteralExpressionService.class);

        ConfigurationException exception = assertThrows(ConfigurationException.class, service::literalName);

        assertEquals("@RunAs name on " + LiteralExpressionService.class.getName() + "#literalName holds an expression"
            + " that was not evaluated. Upgrade Micronaut Core to 5.2.26 or later.", exception.getMessage());
        assertEquals(0, service.invocations.get());
    }

    @Test
    void unevaluatedExpressionInRolesIsRejected() {
        LiteralExpressionService service = context.getBean(LiteralExpressionService.class);

        ConfigurationException exception = assertThrows(ConfigurationException.class, service::literalRole);

        assertEquals("@RunAs roles on " + LiteralExpressionService.class.getName() + "#literalRole holds an expression"
            + " that was not evaluated. Upgrade Micronaut Core to 5.2.26 or later.", exception.getMessage());
        assertEquals(0, service.invocations.get());
    }

    @Test
    void olderCoreMetadataWithRunAsOnMethodAndClassIsRejected() {
        AnnotationMetadata metadata = methodMetadata(BothLevelsService.class, METHOD_LEVEL);
        FakeInvocation invocation = new FakeInvocation(BothLevelsService.class, METHOD_LEVEL, new OlderCoreMetadata(metadata));

        ConfigurationException exception = assertThrows(
            ConfigurationException.class,
            () -> new RunAsInterceptor().intercept(invocation.context())
        );

        assertEquals("@RunAs on both " + BothLevelsService.class.getName() + "#methodLevel and its class cannot be"
            + " applied: the method's annotation cannot be read without the class's. Upgrade Micronaut Core to 5.2.26"
            + " or later.", exception.getMessage());
        assertEquals(0, invocation.proceeded.get());
    }

    @Test
    void currentCoreMetadataWithRunAsOnMethodAndClassIsAccepted() {
        AnnotationMetadata metadata = methodMetadata(BothLevelsService.class, METHOD_LEVEL);

        Authentication authentication = RunAsInterceptor.authentication(
            new FakeInvocation(BothLevelsService.class, METHOD_LEVEL, metadata).context()
        );

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), List.copyOf(authentication.getRoles()));
    }

    @Test
    void olderCoreMetadataWithRunAsOnlyOnMethodIsAccepted() {
        AnnotationMetadata metadata = methodMetadata(MethodLevelOnlyService.class, METHOD_LEVEL);

        Authentication authentication = RunAsInterceptor.authentication(
            new FakeInvocation(MethodLevelOnlyService.class, METHOD_LEVEL, new OlderCoreMetadata(metadata)).context()
        );

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), List.copyOf(authentication.getRoles()));
    }

    @Test
    void olderCoreMetadataWithRunAsOnlyOnClassIsAccepted() {
        AnnotationMetadata metadata = methodMetadata(BothLevelsService.class, "otherAnnotation");

        Authentication authentication = RunAsInterceptor.authentication(
            new FakeInvocation(BothLevelsService.class, "otherAnnotation", new OlderCoreMetadata(metadata)).context()
        );

        assertEquals("system", authentication.getName());
        assertEquals(List.of("ROLE_ADMIN"), List.copyOf(authentication.getRoles()));
    }

    private AnnotationMetadata methodMetadata(Class<?> beanType, String methodName) {
        AnnotationMetadata metadata = context.getBeanDefinition(beanType)
            .getRequiredMethod(methodName)
            .getAnnotationMetadata();
        // The current Core separates the method's annotations from the class's.
        assertInstanceOf(AnnotationMetadataHierarchy.class, metadata.getTargetAnnotationMetadata());
        assertNotSame(metadata, metadata.getDeclaredMetadata());
        return metadata;
    }

    /**
     * Metadata whose declared metadata is the combined metadata, as an older Micronaut Core returns it.
     *
     * @param metadata The metadata of the current Core
     */
    private record OlderCoreMetadata(AnnotationMetadata metadata) implements AnnotationMetadataDelegate {
        @Override
        public AnnotationMetadata getAnnotationMetadata() {
            return metadata;
        }

        @Override
        public AnnotationMetadata getDeclaredMetadata() {
            return this;
        }
    }

    /**
     * A method invocation context answering only what {@link RunAsInterceptor} reads before the method proceeds.
     */
    private static final class FakeInvocation {
        private final AtomicInteger proceeded = new AtomicInteger();
        private final Class<?> declaringType;
        private final String methodName;
        private final AnnotationMetadata metadata;

        private FakeInvocation(Class<?> declaringType, String methodName, AnnotationMetadata metadata) {
            this.declaringType = declaringType;
            this.methodName = methodName;
            this.metadata = metadata;
        }

        @SuppressWarnings("unchecked")
        MethodInvocationContext<Object, Object> context() {
            InvocationHandler handler = (proxy, method, args) -> switch (method.getName()) {
                case "getAnnotationMetadata" -> metadata;
                case "getDeclaringType" -> declaringType;
                case "getMethodName" -> methodName;
                case "proceed" -> {
                    proceeded.incrementAndGet();
                    yield null;
                }
                default -> throw new UnsupportedOperationException(method.getName());
            };
            return (MethodInvocationContext<Object, Object>) Proxy.newProxyInstance(
                MethodInvocationContext.class.getClassLoader(),
                new Class<?>[]{MethodInvocationContext.class},
                handler
            );
        }
    }

    private static Authentication currentAuthentication() {
        Authentication authentication = SecurityContextHolder.getSecurityContext().getAuthentication();
        assertNotNull(authentication);
        return authentication;
    }

    @Documented
    @Retention(RetentionPolicy.RUNTIME)
    @Target(ElementType.METHOD)
    @interface Unrelated {
    }

    @RunAs(name = "system", roles = "ROLE_ADMIN")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class BothLevelsService {
        @RunAs(name = "reader", roles = "ROLE_READER")
        Authentication methodLevel() {
            return currentAuthentication();
        }

        @Unrelated
        Authentication otherAnnotation() {
            return currentAuthentication();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class MethodLevelOnlyService {
        @RunAs(name = "reader", roles = "ROLE_READER")
        Authentication methodLevel() {
            return currentAuthentication();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class LiteralExpressionService {
        final AtomicInteger invocations = new AtomicInteger();

        @RunAs(name = "${runas.literal-name}", roles = "ROLE_READER")
        Authentication literalName() {
            invocations.incrementAndGet();
            return currentAuthentication();
        }

        @RunAs(name = "reader", roles = "${runas.literal-role}")
        Authentication literalRole() {
            invocations.incrementAndGet();
            return currentAuthentication();
        }
    }
}
