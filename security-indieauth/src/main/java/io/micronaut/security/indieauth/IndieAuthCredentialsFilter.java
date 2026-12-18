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

import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.annotation.ClientFilter;
import io.micronaut.http.annotation.RequestFilter;

import java.util.List;

/**
 * Removes credentials that application client filters add to the requests of the IndieAuth client, which go to hosts
 * that anonymous users choose. It runs after the other client filters, unless one of them also has the highest
 * precedence, and only for the requests of the IndieAuth
 * client: other filters, such as tracing, still apply.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@ClientFilter(ClientFilter.MATCH_ALL_PATTERN)
final class IndieAuthCredentialsFilter implements Ordered {

    /**
     * The request attribute that marks the requests of the IndieAuth client.
     */
    static final String ATTRIBUTE = "micronaut.security.indieauth.request";

    private static final List<String> CREDENTIAL_HEADERS = List.of(HttpHeaders.AUTHORIZATION, HttpHeaders.PROXY_AUTHORIZATION, HttpHeaders.COOKIE);

    /**
     * @param request A request of an HTTP client
     */
    @RequestFilter
    void removeCredentials(MutableHttpRequest<?> request) {
        if (request.getAttribute(ATTRIBUTE).isPresent()) {
            CREDENTIAL_HEADERS.forEach(request.getHeaders()::remove);
        }
    }

    /**
     * The client runs request filters from the lowest precedence to the highest, so the highest precedence runs this
     * filter after the filters of the application (verified with Micronaut Core 5.2).
     *
     * @return The highest precedence
     */
    @Override
    public int getOrder() {
        return HIGHEST_PRECEDENCE;
    }
}
