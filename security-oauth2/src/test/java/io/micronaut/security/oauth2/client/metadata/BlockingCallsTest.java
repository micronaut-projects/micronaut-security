package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.netty.util.concurrent.FastThreadLocalThread;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BlockingCallsTest {

    static List<BlockingCalls> implementations() {
        return List.of(new NettyBlockingCalls(), new DefaultBlockingCalls());
    }

    private static boolean arePermitted(BlockingCalls blockingCalls, Function<Runnable, Thread> thread) throws Exception {
        CompletableFuture<Boolean> result = new CompletableFuture<>();
        thread.apply(() -> result.complete(blockingCalls.arePermitted())).start();
        return result.get(10, TimeUnit.SECONDS);
    }

    @ParameterizedTest
    @MethodSource("implementations")
    void otherThreadsMayBlock(BlockingCalls blockingCalls) throws Exception {
        assertTrue(arePermitted(blockingCalls, Thread::new));
        assertTrue(arePermitted(blockingCalls, Thread.ofVirtual()::unstarted));
    }

    @ParameterizedTest
    @MethodSource("implementations")
    void threadsOfReactorMayNotBlock(BlockingCalls blockingCalls) throws Exception {
        assertFalse(Mono.fromCallable(blockingCalls::arePermitted).subscribeOn(Schedulers.parallel()).toFuture().get(10, TimeUnit.SECONDS));
        assertTrue(Mono.fromCallable(blockingCalls::arePermitted).subscribeOn(Schedulers.boundedElastic()).toFuture().get(10, TimeUnit.SECONDS));
    }

    @Test
    void threadsOfNettyMayBlockOnlyIfTheyPermitIt() throws Exception {
        assertFalse(arePermitted(new NettyBlockingCalls(), FastThreadLocalThread::new));
        assertTrue(arePermitted(new NettyBlockingCalls(), runnable -> new FastThreadLocalThread(runnable) {
            @Override
            public boolean permitBlockingCalls() {
                return true;
            }
        }));
    }

    @Test
    void onlyTheImplementationForNettyIsABeanWithNetty() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            assertEquals(1, ctx.getBeansOfType(BlockingCalls.class).size());
            assertInstanceOf(NettyBlockingCalls.class, ctx.getBean(BlockingCalls.class));
        }
    }

    @Test
    void theDefaultImplementationIsUsedWithoutNetty() {
        assertArrayEquals(new String[] {FastThreadLocalThread.class.getName()}, DefaultBlockingCalls.class.getAnnotation(Requires.class).missingClasses());
    }
}
