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
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.naming.Named;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import io.micronaut.security.oauth2.client.ClientPassword;

/**
 * Reactive handler of the access token requests of an OAuth 2.0 grant type.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
public interface ReactiveGrantTypeHandler extends Named {

    @SingleResult
    Publisher<HttpResponse<?>> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword);

    default String getGrantType() {
        return getName();
    }
}
