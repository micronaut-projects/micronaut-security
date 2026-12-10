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

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Reactor declares the context keys of the caller's callbacks as package-private constants, so the run-as publisher
 * repeats them as string literals. This test fails if Reactor renames one of them, or adds a context-kept callback
 * key to {@code Hooks} that the run-as publisher does not wrap.
 */
class RunAsPublisherHookKeysTest {

    @Test
    void consumerHookKeysMatchReactor() throws Exception {
        assertEquals(List.of(
            reactorKey("reactor.core.publisher.Hooks", "KEY_ON_DISCARD"),
            reactorKey("reactor.core.publisher.Hooks", "KEY_ON_NEXT_DROPPED"),
            reactorKey("reactor.core.publisher.Hooks", "KEY_ON_ERROR_DROPPED")
        ), RunAsPublisher.CALLER_CONSUMER_HOOK_KEYS);
    }

    @Test
    void functionHookKeysMatchReactor() throws Exception {
        assertEquals(List.of(
            reactorKey("reactor.core.publisher.OnNextFailureStrategy", "KEY_ON_NEXT_ERROR_STRATEGY"),
            reactorKey("reactor.core.publisher.Hooks", "KEY_ON_OPERATOR_ERROR"),
            reactorKey("reactor.core.publisher.Hooks", "KEY_ON_REJECTED_EXECUTION")
        ), RunAsPublisher.CALLER_FUNCTION_HOOK_KEYS);
    }

    @Test
    void everyContextKeptCallbackKeyOfReactorIsWrapped() throws Exception {
        Set<String> reactorKeys = new TreeSet<>();
        for (Field field : Class.forName("reactor.core.publisher.Hooks").getDeclaredFields()) {
            if (Modifier.isStatic(field.getModifiers()) && field.getType() == String.class) {
                field.setAccessible(true);
                String value = (String) field.get(null);
                if (value.endsWith(".local")) {
                    reactorKeys.add(value);
                }
            }
        }
        reactorKeys.add(reactorKey("reactor.core.publisher.OnNextFailureStrategy", "KEY_ON_NEXT_ERROR_STRATEGY"));
        Set<String> wrappedKeys = new TreeSet<>(RunAsPublisher.CALLER_CONSUMER_HOOK_KEYS);
        wrappedKeys.addAll(RunAsPublisher.CALLER_FUNCTION_HOOK_KEYS);
        assertEquals(reactorKeys, wrappedKeys);
    }

    private static String reactorKey(String className, String fieldName) throws Exception {
        Field field = Class.forName(className).getDeclaredField(fieldName);
        field.setAccessible(true);
        return (String) field.get(null);
    }
}
