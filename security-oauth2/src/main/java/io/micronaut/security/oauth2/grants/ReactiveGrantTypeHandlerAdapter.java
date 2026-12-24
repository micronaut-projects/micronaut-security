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
package io.micronaut.security.oauth2.grants;

import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.core.async.publisher.Publishers;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.security.oauth2.client.ClientPassword;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;

/**
 * Adapts a {@link GrantTypeHandler} to a {@link ReactiveGrantTypeHandler}.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
public class ReactiveGrantTypeHandlerAdapter implements ReactiveGrantTypeHandler {
    private final GrantTypeHandler delegate;

    public ReactiveGrantTypeHandlerAdapter(GrantTypeHandler delegate) {
        this.delegate = delegate;
    }

    @Override
    public Publisher<HttpResponse<?>> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword) {
        return Publishers.just(delegate.handle(request, accessTokenRequest, clientPassword));
    }

    @Override
    public String getName() {
        return delegate.getName();
    }
}
