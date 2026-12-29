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
package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Internal;
import io.netty.util.concurrent.FastThreadLocalThread;
import jakarta.inject.Singleton;
import reactor.core.scheduler.Schedulers;

/**
 * The threads Reactor does not allow to block, and the threads of Netty which do not permit blocking calls, may not block.
 * The event loop threads of Micronaut are both by default, but can be configured not to be known to Reactor.
 *
 * @since 5.6.0
 */
@Internal
@Singleton
@Requires(classes = FastThreadLocalThread.class)
final class NettyBlockingCalls implements BlockingCalls {

    @Override
    public boolean arePermitted() {
        return !Schedulers.isInNonBlockingThread()
            && (!(Thread.currentThread() instanceof FastThreadLocalThread thread) || thread.permitBlockingCalls());
    }
}
