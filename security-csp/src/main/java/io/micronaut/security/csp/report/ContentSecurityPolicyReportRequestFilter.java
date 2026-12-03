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
package io.micronaut.security.csp.report;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpMethod;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpRequestWrapper;
import io.micronaut.http.ServerHttpRequest;
import io.micronaut.http.annotation.RequestFilter;
import io.micronaut.http.annotation.ServerFilter;
import io.micronaut.http.server.annotation.PreMatching;
import org.jspecify.annotations.Nullable;

/**
 * Keeps the server request of a report delivery for {@link ContentSecurityPolicyController}, which
 * reads the body from it as a stream.
 *
 * <p>A filter can continue with a mutable view of the request, for example to add a header. On the
 * Netty server such a view is neither the server request nor a {@link HttpRequestWrapper}, so the
 * controller could not reach the body from the request it receives. This filter runs before route
 * matching and before the other filters, while the request is still the server request, and
 * stores it in an attribute, which every view of the request shares.</p>
 */
@Requires(beans = ContentSecurityPolicyController.class)
@ServerFilter(value = "${" + ContentSecurityPolicyControllerConfigurationProperties.PREFIX + ".path:"
    + ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH + "}", methods = HttpMethod.POST)
@Internal
final class ContentSecurityPolicyReportRequestFilter implements Ordered {
    /**
     * The request attribute that holds the server request of a report delivery.
     */
    static final String SERVER_REQUEST_ATTRIBUTE = "io.micronaut.security.csp.report.server-request";

    /**
     * Stores the server request of a report delivery.
     *
     * @param request the request, before any other filter replaced it
     */
    @PreMatching
    @RequestFilter
    void keepServerRequest(HttpRequest<?> request) {
        ServerHttpRequest<?> serverRequest = serverRequest(request);
        if (serverRequest != null) {
            request.setAttribute(SERVER_REQUEST_ATTRIBUTE, serverRequest);
        }
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }

    /**
     * Returns the server request of a request: the request itself or the one it wraps.
     *
     * @param request the request
     * @return the server request, or {@code null} when the request is not, and does not wrap, one
     */
    static @Nullable ServerHttpRequest<?> serverRequest(HttpRequest<?> request) {
        for (HttpRequest<?> candidate = request; candidate != null;
             candidate = candidate instanceof HttpRequestWrapper<?> wrapper ? wrapper.getDelegate() : null) {
            if (candidate instanceof ServerHttpRequest<?> serverRequest) {
                return serverRequest;
            }
        }
        return null;
    }
}
