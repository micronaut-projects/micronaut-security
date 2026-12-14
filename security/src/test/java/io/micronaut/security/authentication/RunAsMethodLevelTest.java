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

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Bean;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.security.annotation.RunAs;
import io.micronaut.security.annotation.RunAs.Attribute;
import io.micronaut.security.context.SecurityContextHolder;
import io.micronaut.security.context.ServerRequestContextSecurityContextSupplier;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import reactor.core.publisher.Mono;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class RunAsMethodLevelTest {

    private static final String SPEC_NAME = "RunAsMethodLevelTest";
    private static final String TENANT = "tenant";
    private static final String FACTORY = "factory";

    // A context per test gives every test fresh singletons, so the invocation counter starts at zero.
    private ApplicationContext context;

    @BeforeEach
    void startContext() {
        context = ApplicationContext.run(Map.of(
            "spec.name", SPEC_NAME,
            "runas.name", "placeholder-user",
            "runas.role", "ROLE_PLACEHOLDER",
            "runas.class-name", "class-placeholder-user",
            "runas.class-role", "ROLE_CLASS_PLACEHOLDER"
        ));
    }

    @AfterEach
    void stopContext() {
        context.close();
    }

    @Test
    void classLevelRunAsAppliesToMethodWithoutItsOwn() {
        Authentication authentication = context.getBean(ClassLevelService.class).classLevel();

        assertEquals("system", authentication.getName());
        assertEquals(List.of("ROLE_ADMIN"), roles(authentication));
        assertEquals("all", authentication.getAttributes().get(TENANT));
    }

    @Test
    void classLevelRunAsAppliesToMethodWithOtherAnnotations() {
        Authentication authentication = context.getBean(ClassLevelService.class).otherAnnotation();

        assertEquals("system", authentication.getName());
        assertEquals(List.of("ROLE_ADMIN"), roles(authentication));
        assertEquals("all", authentication.getAttributes().get(TENANT));
    }

    @Test
    void methodLevelRolesReplaceClassLevelRoles() {
        Authentication authentication = context.getBean(ClassLevelService.class).replaceRoles();

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
    }

    @Test
    void methodLevelRolesAppendToCallerNotToClassLevel() {
        ClassLevelService service = context.getBean(ClassLevelService.class);

        Authentication authentication = caller(List.of("ROLE_USER"), Map.of()).propagate(service::appendRoles);

        assertEquals("sherlock", authentication.getName());
        assertEquals(List.of("ROLE_USER", "ROLE_READER"), roles(authentication));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    @Test
    void methodLevelDoesNotInheritClassLevelNameOrAttributes() {
        Authentication authentication = context.getBean(ClassLevelService.class).nameAndRoles();

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    @Test
    void methodLevelAppendFlagsDoNotComeFromClassLevel() {
        ReplacingClassLevelService service = context.getBean(ReplacingClassLevelService.class);

        Authentication authentication = caller(List.of("ROLE_USER"), Map.of("department", "baker-street"))
            .propagate(service::appendRoles);

        assertEquals("sherlock", authentication.getName());
        assertEquals(List.of("ROLE_USER", "ROLE_READER"), roles(authentication));
        assertEquals("baker-street", authentication.getAttributes().get("department"));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    @Test
    void methodLevelWithoutNameAndWithoutCallerIsRejected() {
        ClassLevelService service = context.getBean(ClassLevelService.class);

        ConfigurationException exception = assertThrows(ConfigurationException.class, service::appendRoles);

        assertEquals("@RunAs name cannot be blank on " + ClassLevelService.class.getName() + "#appendRoles when"
            + " there is no current authentication. Set name on the method's @RunAs: a method-level @RunAs does not"
            + " use the name of the class-level @RunAs.", exception.getMessage());
        assertEquals(0, service.appendRolesInvocations.get());
    }

    @Test
    void stereotypeOnMethodReplacesClassLevel() {
        ClassLevelService service = context.getBean(ClassLevelService.class);

        Authentication authentication = caller(List.of("ROLE_USER"), Map.of()).propagate(service::stereotype);

        assertEquals("sherlock", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    @Test
    void methodLevelPlaceholdersAreResolvedAndReplaceClassLevel() {
        Authentication authentication = context.getBean(ClassLevelService.class).placeholders();

        assertEquals("placeholder-user", authentication.getName());
        assertEquals(List.of("ROLE_PLACEHOLDER"), roles(authentication));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    @Test
    void classLevelPlaceholdersStillResolveForMethodsWithoutTheirOwn() {
        Authentication authentication = context.getBean(ClassLevelPlaceholderService.class).classLevel();

        assertEquals("class-placeholder-user", authentication.getName());
        assertEquals(List.of("ROLE_CLASS_PLACEHOLDER"), roles(authentication));
    }

    @Test
    void methodLevelExpressionIsEvaluatedAndReplacesClassLevel() {
        Authentication authentication = context.getBean(ClassLevelService.class).expression("watson");

        assertEquals("watson", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    @Test
    void methodLevelPlaceholderAndExpressionTogether() {
        Authentication authentication = context.getBean(ClassLevelService.class).expressionAndPlaceholder("watson");

        assertEquals("watson", authentication.getName());
        assertEquals(List.of("ROLE_PLACEHOLDER"), roles(authentication));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    // Characterization: Core merges an overriding method's @RunAs with the overridden method's member by member at
    // build time, so members the overriding method does not set come from the overridden method, not from the class.
    @Test
    @DisplayName("Characterization of Core's member-wise merge with an overridden method, ignoring the class: update with Core")
    void overridingMethodMergesMembersOfOverriddenMethodAndIgnoresClassLevel() {
        Authentication authentication = context.getBean(OverridingService.class).overridden();

        assertEquals("base-user", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertEquals("base", authentication.getAttributes().get(TENANT));
    }

    @Test
    @DisplayName("Characterization of Core's member-wise merge with an overridden method: update with Core")
    void overridingMethodMergesMembersOfOverriddenMethod() {
        Authentication authentication = context.getBean(OverridingWithoutClassLevelService.class).overridden();

        assertEquals("base-user", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertEquals("base", authentication.getAttributes().get(TENANT));
    }

    @Test
    void inheritedClassLevelRunAsAppliesToMethodWithoutItsOwn() {
        Authentication authentication = context.getBean(InheritedClassLevelService.class).classLevel();

        assertEquals("system", authentication.getName());
        assertEquals(List.of("ROLE_ADMIN"), roles(authentication));
        assertEquals("all", authentication.getAttributes().get(TENANT));
    }

    @Test
    void inheritedClassLevelRunAsAppliesToInheritedMethod() {
        Authentication authentication = context.getBean(InheritedClassLevelService.class).inheritedMethod();

        assertEquals("system", authentication.getName());
        assertEquals(List.of("ROLE_ADMIN"), roles(authentication));
        assertEquals("all", authentication.getAttributes().get(TENANT));
    }

    // Characterization: Core merges a class-level @RunAs with the one of a superclass member by member, and methods
    // without their own @RunAs keep that merge.
    // These pin why RunAsInterceptor reads single-layer metadata whole: the declared metadata of the class would drop
    // the name and attributes the class-level @RunAs takes from the superclass's @RunAs.
    @Test
    @DisplayName("Characterization of Core's class/superclass merge for a method without annotations: update with Core")
    void classLevelRunAsMergedWithSuperclassRunAsAppliesToMethodsWithoutTheirOwn() {
        assertMergedClassLevel(context.getBean(MergedClassLevelService.class).classLevel());
    }

    @Test
    @DisplayName("Characterization of Core's class/superclass merge for a method with other annotations: update with Core")
    void classLevelRunAsMergedWithSuperclassRunAsAppliesToMethodsWithOtherAnnotations() {
        assertMergedClassLevel(context.getBean(MergedClassLevelService.class).otherAnnotation());
    }

    @Test
    @DisplayName("Characterization of Core's class/superclass merge for an inherited method: update with Core")
    void classLevelRunAsMergedWithSuperclassRunAsAppliesToInheritedMethods() {
        assertMergedClassLevel(context.getBean(MergedClassLevelService.class).inheritedMethod());
    }

    @Test
    void methodLevelReplacesClassLevelMergedWithSuperclass() {
        Authentication authentication = context.getBean(MergedClassLevelService.class).methodLevel();

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertEquals(Map.of(), authentication.getAttributes());
    }

    @Test
    void methodLevelAttributesReplaceClassLevelAttributes() {
        Authentication authentication = context.getBean(ClassLevelService.class).attributes();

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertEquals(Map.of("scope", "method", TENANT, "method"), authentication.getAttributes());
    }

    @Test
    void methodLevelReplaceFlagsDropCallerRolesAndAttributes() {
        ClassLevelService service = context.getBean(ClassLevelService.class);

        Authentication authentication = caller(List.of("ROLE_USER"), Map.of("department", "baker-street"))
            .propagate(service::replaceAll);

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertEquals(Map.of(), authentication.getAttributes());
    }

    @Test
    void methodLevelReplacesClassLevelStereotype() {
        Authentication authentication = context.getBean(StereotypeClassLevelService.class).methodLevel();

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_X"), roles(authentication));
    }

    @Test
    void classLevelStereotypeAppliesToMethodWithoutItsOwn() {
        StereotypeClassLevelService service = context.getBean(StereotypeClassLevelService.class);

        Authentication authentication = caller(List.of("ROLE_USER"), Map.of()).propagate(service::classLevel);

        assertEquals("sherlock", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
    }

    @Test
    void methodLevelReplacesClassLevelForCompletionStage() throws Exception {
        Authentication authentication = context.getBean(ClassLevelService.class).completionStage()
            .toCompletableFuture().get(10, TimeUnit.SECONDS);

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    @Test
    void methodLevelReplacesClassLevelForPublisher() {
        Authentication authentication = context.getBean(ClassLevelService.class).publisher().block();

        assertNotNull(authentication);
        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    // Characterization: Core merges the @RunAs of a factory method with the @RunAs of the produced type member by
    // member, so methods of the produced type without their own @RunAs get the factory's roles and the type's name.
    @Test
    @DisplayName("Characterization of Core's factory method/produced type merge: update with Core")
    void factoryMethodRunAsMergesWithProducedTypeRunAs() {
        Authentication authentication = producedService().typeLevel();

        assertEquals("type", authentication.getName());
        assertEquals(List.of("ROLE_ADMIN"), roles(authentication));
        assertEquals(Map.of(TENANT, "type"), authentication.getAttributes());
    }

    @Test
    void methodLevelReplacesFactoryMethodAndProducedTypeRunAs() {
        Authentication authentication = producedService().methodLevel();

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertEquals(Map.of(), authentication.getAttributes());
    }

    // Characterization: Core gives an implementation method the @RunAs of the interface method it implements as
    // its own, so the class-level @RunAs does not apply to it.
    @Test
    @DisplayName("Characterization of Core's interface method merge: update with Core")
    void interfaceMethodRunAsIsUsedAsTheImplementationMethodsOwn() {
        Authentication authentication = context.getBean(InterfaceImplementationService.class).fromInterface();

        assertEquals("iface-user", authentication.getName());
        assertEquals(List.of("ROLE_ADMIN"), roles(authentication));
        assertEquals(Map.of(), authentication.getAttributes());
    }

    // The annotated type is also a bean of its own, so select the one the factory produces.
    private ProducedService producedService() {
        return context.getBean(ProducedService.class, Qualifiers.byName(FACTORY));
    }

    private static void assertMergedClassLevel(Authentication authentication) {
        assertEquals("parent", authentication.getName());
        assertEquals(List.of("ROLE_CHILD"), roles(authentication));
        assertEquals("parent", authentication.getAttributes().get(TENANT));
    }

    @Test
    void methodLevelReplacesInheritedClassLevel() {
        Authentication authentication = context.getBean(InheritedClassLevelService.class).methodLevel();

        assertEquals("reader", authentication.getName());
        assertEquals(List.of("ROLE_READER"), roles(authentication));
        assertFalse(authentication.getAttributes().containsKey(TENANT));
    }

    private static PropagatedContext caller(List<String> roles, Map<String, Object> attributes) {
        return ServerRequestContextSecurityContextSupplier.withAuthentication(
            Authentication.build("sherlock", roles, attributes)
        );
    }

    private static List<String> roles(Authentication authentication) {
        return List.copyOf(authentication.getRoles());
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

    @Documented
    @Retention(RetentionPolicy.RUNTIME)
    @Target({ElementType.METHOD, ElementType.TYPE})
    @RunAs(value = "ROLE_READER", appendRoles = false)
    @interface ReaderOnly {
    }

    @RunAs(name = "system", roles = "ROLE_ADMIN", attributes = @Attribute(key = TENANT, value = "all"))
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class ClassLevelService {
        final AtomicInteger appendRolesInvocations = new AtomicInteger();

        Authentication classLevel() {
            return currentAuthentication();
        }

        @Unrelated
        Authentication otherAnnotation() {
            return currentAuthentication();
        }

        @RunAs(name = "reader", roles = "ROLE_READER", appendRoles = false)
        Authentication replaceRoles() {
            return currentAuthentication();
        }

        @RunAs("ROLE_READER")
        Authentication appendRoles() {
            appendRolesInvocations.incrementAndGet();
            return currentAuthentication();
        }

        @RunAs(name = "reader", roles = "ROLE_READER")
        Authentication nameAndRoles() {
            return currentAuthentication();
        }

        @ReaderOnly
        Authentication stereotype() {
            return currentAuthentication();
        }

        @RunAs(name = "${runas.name}", roles = "${runas.role}", appendRoles = false)
        Authentication placeholders() {
            return currentAuthentication();
        }

        @RunAs(name = "#{ #username }", roles = "ROLE_READER", appendRoles = false)
        Authentication expression(String username) {
            return currentAuthentication();
        }

        @RunAs(name = "#{ #username }", roles = "${runas.role}", appendRoles = false)
        Authentication expressionAndPlaceholder(String username) {
            return currentAuthentication();
        }

        @RunAs(
            name = "reader",
            roles = "ROLE_READER",
            attributes = {@Attribute(key = "scope", value = "method"), @Attribute(key = TENANT, value = "method")}
        )
        Authentication attributes() {
            return currentAuthentication();
        }

        @RunAs(name = "reader", roles = "ROLE_READER", appendRoles = false, appendAttributes = false)
        Authentication replaceAll() {
            return currentAuthentication();
        }

        @RunAs(name = "reader", roles = "ROLE_READER")
        CompletionStage<Authentication> completionStage() {
            return CompletableFuture.completedFuture(currentAuthentication());
        }

        @RunAs(name = "reader", roles = "ROLE_READER")
        Mono<Authentication> publisher() {
            return Mono.fromCallable(RunAsMethodLevelTest::currentAuthentication);
        }
    }

    @RunAs(
        name = "system",
        roles = "ROLE_ADMIN",
        appendRoles = false,
        appendAttributes = false,
        attributes = @Attribute(key = TENANT, value = "all")
    )
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class ReplacingClassLevelService {
        @RunAs("ROLE_READER")
        Authentication appendRoles() {
            return currentAuthentication();
        }
    }

    @RunAs(name = "${runas.class-name}", roles = "${runas.class-role}")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class ClassLevelPlaceholderService {
        Authentication classLevel() {
            return currentAuthentication();
        }
    }

    abstract static class OverriddenService {
        @RunAs(name = "base-user", roles = "ROLE_ADMIN", attributes = @Attribute(key = TENANT, value = "base"))
        Authentication overridden() {
            return currentAuthentication();
        }
    }

    @RunAs(name = "system", roles = "ROLE_CLASS")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class OverridingService extends OverriddenService {
        @Override
        @RunAs(value = "ROLE_READER", appendRoles = false)
        Authentication overridden() {
            return currentAuthentication();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class OverridingWithoutClassLevelService extends OverriddenService {
        @Override
        @RunAs(value = "ROLE_READER", appendRoles = false)
        Authentication overridden() {
            return currentAuthentication();
        }
    }

    @RunAs(name = "system", roles = "ROLE_ADMIN", attributes = @Attribute(key = TENANT, value = "all"))
    abstract static class InheritedClassLevelParent {
        Authentication inheritedMethod() {
            return currentAuthentication();
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class InheritedClassLevelService extends InheritedClassLevelParent {
        Authentication classLevel() {
            return currentAuthentication();
        }

        @RunAs(name = "reader", roles = "ROLE_READER")
        Authentication methodLevel() {
            return currentAuthentication();
        }
    }

    @RunAs(name = "parent", roles = "ROLE_PARENT", attributes = @Attribute(key = TENANT, value = "parent"))
    abstract static class MergedClassLevelParent {
        Authentication inheritedMethod() {
            return currentAuthentication();
        }
    }

    @RunAs(roles = "ROLE_CHILD")
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class MergedClassLevelService extends MergedClassLevelParent {
        Authentication classLevel() {
            return currentAuthentication();
        }

        @RunAs(name = "reader", roles = "ROLE_READER")
        Authentication methodLevel() {
            return currentAuthentication();
        }

        @Unrelated
        Authentication otherAnnotation() {
            return currentAuthentication();
        }
    }

    @ReaderOnly
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class StereotypeClassLevelService {
        Authentication classLevel() {
            return currentAuthentication();
        }

        @RunAs(name = "reader", roles = "ROLE_X")
        Authentication methodLevel() {
            return currentAuthentication();
        }
    }

    @RunAs(name = "type", roles = "ROLE_TYPE", attributes = @Attribute(key = TENANT, value = "type"))
    public static class ProducedService {
        // Public: the factory-produced proxy did not intercept these methods when they were package-private.
        public Authentication typeLevel() {
            return currentAuthentication();
        }

        @RunAs(name = "reader", roles = "ROLE_READER")
        public Authentication methodLevel() {
            return currentAuthentication();
        }
    }

    @Factory
    @Requires(property = "spec.name", value = SPEC_NAME)
    static class ProducedServiceFactory {
        @Bean
        @Singleton
        @Named(FACTORY)
        @RunAs(roles = "ROLE_ADMIN")
        ProducedService producedService() {
            return new ProducedService();
        }
    }

    interface RunAsInterface {
        @RunAs(name = "iface-user", roles = "ROLE_ADMIN")
        Authentication fromInterface();
    }

    @RunAs(name = "system", roles = "ROLE_CLASS", attributes = @Attribute(key = TENANT, value = "class"))
    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class InterfaceImplementationService implements RunAsInterface {
        @Override
        public Authentication fromInterface() {
            return currentAuthentication();
        }
    }
}
