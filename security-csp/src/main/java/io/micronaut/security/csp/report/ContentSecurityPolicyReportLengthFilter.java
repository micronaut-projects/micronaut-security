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
import io.micronaut.http.HttpMethod;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.annotation.RequestFilter;
import io.micronaut.http.annotation.ServerFilter;
import io.micronaut.http.codec.CodecException;
import io.micronaut.web.router.RouteAttributes;
import io.micronaut.web.router.RouteInfo;
import org.jspecify.annotations.Nullable;

/**
 * Rejects a report delivery whose {@code Content-Length} declares more than
 * {@link ContentSecurityPolicyReportBodyReader#MAX_BODY_BYTES} before the server binds its body for
 * {@link ContentSecurityPolicyController}: a servlet runtime reads a body with a declared length
 * completely as soon as it opens it. The server binds the body only after all filters ran, and this
 * filter reads nothing but the header, so its order among the other filters does not matter.
 */
@Requires(beans = ContentSecurityPolicyController.class)
@ServerFilter(value = ServerFilter.MATCH_ALL_PATTERN, methods = HttpMethod.POST)
@Internal
final class ContentSecurityPolicyReportLengthFilter {
    private final ContentSecurityPolicyReportBodyReader reader;

    /**
     * @param reader checks and logs the declared length of a batch
     */
    ContentSecurityPolicyReportLengthFilter(ContentSecurityPolicyReportBodyReader reader) {
        this.reader = reader;
    }

    /**
     * Answers HTTP 400 to a delivery whose body declares more than the limit.
     *
     * @param request the report delivery
     * @return HTTP 400, or {@code null} to continue with a body within the limit or without a declared length
     */
    @RequestFilter
    @Nullable HttpResponse<Void> rejectDeclaredLengthOverTheLimit(HttpRequest<?> request) {
        // The configured URI may contain filter pattern characters or serve other media types.
        RouteInfo<?> route = RouteAttributes.getRouteInfo(request).orElse(null);
        if (route == null || route.getDeclaringType() != ContentSecurityPolicyController.class) {
            return null;
        }
        try {
            reader.checkDeclaredLength(request.getHeaders());
            return null;
        } catch (CodecException _) {
            // The reader logged the reason; the response does not repeat it to the anonymous client.
            return HttpResponse.badRequest();
        }
    }
}
