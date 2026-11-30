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
package io.micronaut.security.indieauth;

import io.netty.resolver.AddressResolver;
import io.netty.resolver.InetNameResolver;
import io.netty.util.concurrent.EventExecutor;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.ImmediateEventExecutor;
import io.netty.util.concurrent.Promise;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The resolver checks the addresses a name resolves to, which closes the DNS rebinding gap.
 */
class IndieAuthAddressResolverGroupTest {

    private static final Map<String, List<String>> DNS = Map.of(
        "public.example", List.of("93.184.216.34"),
        "rebinding.example", List.of("10.0.0.1"),
        "mixed.example", List.of("93.184.216.34", "127.0.0.1"),
        "empty.example", List.of());

    /**
     * A resolver answering from {@link #DNS}.
     */
    private static final class FakeDns extends InetNameResolver {
        FakeDns(EventExecutor executor) {
            super(executor);
        }

        @Override
        protected void doResolve(String inetHost, Promise<InetAddress> promise) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected void doResolveAll(String inetHost, Promise<List<InetAddress>> promise) {
            List<String> addresses = DNS.get(inetHost);
            if (addresses == null) {
                promise.setFailure(new UnknownHostException(inetHost));
                return;
            }
            promise.setSuccess(addresses.stream().map(address -> {
                try {
                    return InetAddress.getByName(address);
                } catch (UnknownHostException e) {
                    throw new IllegalStateException(e);
                }
            }).toList());
        }
    }

    private static Future<InetSocketAddress> resolve(boolean allowPrivateAddresses, String host) {
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(allowPrivateAddresses, FakeDns::new)) {
            AddressResolver<InetSocketAddress> resolver = group.getResolver(ImmediateEventExecutor.INSTANCE);
            return resolver.resolve(InetSocketAddress.createUnresolved(host, 443));
        }
    }

    private static Future<List<InetSocketAddress>> resolveAll(boolean allowPrivateAddresses, String host) {
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(allowPrivateAddresses, FakeDns::new)) {
            return group.getResolver(ImmediateEventExecutor.INSTANCE).resolveAll(InetSocketAddress.createUnresolved(host, 443));
        }
    }

    @Test
    void publicAddressIsResolved() {
        Future<InetSocketAddress> future = resolve(false, "public.example");
        assertTrue(future.isSuccess());
        assertEquals("93.184.216.34", future.getNow().getAddress().getHostAddress());
        assertEquals(1, resolveAll(false, "public.example").getNow().size());
    }

    @Test
    void nameThatResolvesToAPrivateAddressIsRefused() {
        assertFalse(resolve(false, "rebinding.example").isSuccess());
        assertInstanceOf(UnknownHostException.class, resolve(false, "rebinding.example").cause());
        assertFalse(resolveAll(false, "rebinding.example").isSuccess());
    }

    @Test
    void nameWithAnyBlockedAddressIsRefused() {
        assertFalse(resolve(false, "mixed.example").isSuccess());
    }

    @Test
    void privateAddressesWhenAllowed() {
        assertTrue(resolve(true, "rebinding.example").isSuccess());
        assertEquals(2, resolveAll(true, "mixed.example").getNow().size());
    }

    @Test
    void unknownAndEmptyNamesFail() {
        assertFalse(resolve(true, "unknown.example").isSuccess());
        assertFalse(resolve(true, "empty.example").isSuccess());
        assertFalse(resolveAll(true, "unknown.example").isSuccess());
    }

    @Test
    void literalsAreChecked() {
        // the default delegate resolves literals without a lookup
        try (IndieAuthAddressResolverGroup group = new IndieAuthAddressResolverGroup(new IndieAuthConfigurationProperties())) {
            AddressResolver<InetSocketAddress> resolver = group.getResolver(ImmediateEventExecutor.INSTANCE);
            assertFalse(resolver.resolve(InetSocketAddress.createUnresolved("127.0.0.1", 80)).awaitUninterruptibly().isSuccess());
            assertFalse(resolver.resolve(InetSocketAddress.createUnresolved("169.254.169.254", 80)).awaitUninterruptibly().isSuccess());
            assertTrue(resolver.resolve(InetSocketAddress.createUnresolved("93.184.216.34", 80)).awaitUninterruptibly().isSuccess());
        }
    }
}
