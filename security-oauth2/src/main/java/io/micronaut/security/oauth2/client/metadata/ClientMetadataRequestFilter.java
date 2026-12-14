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
import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.annotation.ClientFilter;
import io.micronaut.http.annotation.Filter;
import io.micronaut.http.annotation.RequestFilter;

import java.net.URI;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Undoes what the client filters of the application, such as token propagation, did to the request for a client metadata
 * document, which is sent to a host an unauthenticated user chose: it restores the URL, which was validated, and removes
 * the headers they added, {@code Host} included, which the HTTP client then derives from the URL. It ignores every other
 * request. This lets a document be fetched although a filter changed the request. {@link ClientMetadataConnectionGuard}
 * checks what is sent, also when a filter ran after this one, and sends nothing if a filter replaced the request.
 *
 * @since 5.6.0
 */
@Internal
@ClientFilter(Filter.MATCH_ALL_PATTERN)
@Requires(beans = DefaultReactiveClientMetadataHttpClient.class)
final class ClientMetadataRequestFilter implements Ordered {

    private static final Set<String> ALLOWED_HEADERS = allowedHeaders();

    private final ClientMetadataRequests requests;

    /**
     * @param requests The requests for client metadata documents
     */
    ClientMetadataRequestFilter(ClientMetadataRequests requests) {
        this.requests = requests;
    }

    private static Set<String> allowedHeaders() {
        Set<String> headers = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        headers.addAll(List.of(HttpHeaders.ACCEPT, HttpHeaders.CONNECTION));
        return headers;
    }

    /**
     * @param request The request
     */
    @RequestFilter
    void filter(MutableHttpRequest<?> request) {
        URI url = requests.url(request);
        if (url != null) {
            request.uri(url);
            for (String name : List.copyOf(request.getHeaders().names())) {
                if (!ALLOWED_HEADERS.contains(name)) {
                    request.getHeaders().remove(name);
                }
            }
        }
    }

    /**
     * Request filters of a client run from the lowest to the highest precedence, so this one runs last.
     */
    @Override
    public int getOrder() {
        return HIGHEST_PRECEDENCE;
    }
}
