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
import jakarta.inject.Singleton;
import reactor.core.publisher.Mono;

/**
 * Default implementation of {@link ClientMetadataHttpClient}, which blocks on a {@link ReactiveClientMetadataHttpClient}.
 *
 * @since 5.6.0
 */
@Singleton
@Internal
@Requires(beans = ReactiveClientMetadataHttpClient.class)
final class DefaultClientMetadataHttpClient implements ClientMetadataHttpClient {
    private final ReactiveClientMetadataHttpClient delegate;
    private final BlockingCalls blockingCalls;

    /**
     * @param delegate The reactive client used to fetch the client metadata.
     * @param blockingCalls Tells whether the calling thread may block.
     */
    DefaultClientMetadataHttpClient(ReactiveClientMetadataHttpClient delegate, BlockingCalls blockingCalls) {
        this.delegate = delegate;
        this.blockingCalls = blockingCalls;
    }

    @Override
    public ClientMetadata clientMetadata(String clientId) {
        return clientMetadataResponse(clientId).metadata();
    }

    @Override
    public ClientMetadataResponse clientMetadataResponse(String clientId) {
        // block() subscribes before it checks the thread, so the document would be fetched anyway
        if (!blockingCalls.arePermitted()) {
            throw new IllegalStateException("The blocking client metadata client was called on the thread "
                + Thread.currentThread().getName() + ", which must not block. Call it from another thread, or use the reactive client");
        }
        return Mono.from(delegate.clientMetadataResponse(clientId))
            .blockOptional()
            .orElseThrow(() -> new InvalidClientMetadataException(InvalidClientMetadataException.Reason.NO_DOCUMENT,
                "No client metadata document was returned"));
    }
}
