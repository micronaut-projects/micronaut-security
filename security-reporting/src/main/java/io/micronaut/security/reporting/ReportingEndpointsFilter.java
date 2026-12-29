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
package io.micronaut.security.reporting;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Internal;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.ResponseFilter;
import io.micronaut.http.annotation.ServerFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Advertises configured Reporting API endpoints on matching HTTP responses.
 *
 * <p>An application-supplied {@code Reporting-Endpoints} header takes precedence. Static
 * {@link ReportingEndpoint} beans and request-specific {@link ReportingEndpointProvider} beans
 * contribute entries; when neither contributes an endpoint, the filter omits the header.</p>
 *
 * <p>Endpoint names must be Structured Fields dictionary keys and endpoints must have a URL. An
 * endpoint failing either check, whether static or request-specific, is omitted, so that it can
 * neither fail the response nor make user agents discard the whole header. A warning is logged
 * once per static endpoint and each time a provider supplies such an endpoint.</p>
 *
 * <p>A {@code 304 Not Modified} response receives no header. A cache that revalidates its stored
 * response updates the stored headers from the {@code 304} response (RFC 9111, Section 4.3.4), so
 * the header would replace the endpoints stored with the page, which other headers of the page,
 * such as its Content Security Policy, name. Without the header, the cache keeps them.</p>
 *
 * <p>Endpoint names are dictionary keys, so they must be unique. When two endpoints share a name
 * the first one is kept and the other is logged and omitted. Static endpoints come before
 * request-specific ones, so a provider cannot replace a static endpoint.</p>
 */
@Requires(classes = ServerFilter.class)
@Requires(condition = ReportingEndpointsFilterCondition.class)
@ServerFilter("${" + ReportingEndpointsFilterConfigurationProperties.PREFIX + ".pattern:" + ServerFilter.MATCH_ALL_PATTERN + "}")
@Internal
final class ReportingEndpointsFilter {
    private static final Logger LOG = LoggerFactory.getLogger(ReportingEndpointsFilter.class);

    private final List<ReportingEndpoint> reportingEndpoints;
    private final Set<String> reportingEndpointNames;
    private final List<ReportingEndpointProvider> reportingEndpointProviders;

    /**
     * Creates the filter from every static endpoint and request-specific endpoint provider.
     *
     * <p>Static endpoints whose name is not a valid Structured Fields dictionary key (RFC 8941),
     * or that have no URL, are logged once here and omitted. So is a static endpoint whose name
     * an earlier static endpoint already uses.</p>
     *
     * @param reportingEndpoints static endpoints to advertise
     * @param reportingEndpointProviders request-specific endpoint providers
     */
    ReportingEndpointsFilter(List<ReportingEndpoint> reportingEndpoints,
                             List<ReportingEndpointProvider> reportingEndpointProviders) {
        List<ReportingEndpoint> validEndpoints = new ArrayList<>(reportingEndpoints.size());
        Set<String> names = new HashSet<>();
        for (ReportingEndpoint endpoint : reportingEndpoints) {
            if (!ReportingEndpointUtils.isValid(endpoint)) {
                LOG.warn("Ignoring the reporting endpoint named \"{}\" ({}): it needs a URL and a name that is a valid Structured Fields dictionary key (RFC 8941) matching {}",
                    endpoint.getName(), endpoint.getClass().getName(), ReportingEndpointUtils.KEY_GRAMMAR);
            } else if (names.add(endpoint.getName())) {
                validEndpoints.add(endpoint);
            } else {
                LOG.warn("Ignoring the reporting endpoint named \"{}\" ({}): another endpoint already uses that name",
                    endpoint.getName(), endpoint.getClass().getName());
            }
        }
        this.reportingEndpoints = List.copyOf(validEndpoints);
        this.reportingEndpointNames = Set.copyOf(names);
        this.reportingEndpointProviders = List.copyOf(reportingEndpointProviders);
    }

    /**
     * Adds the endpoint dictionary unless application code already supplied the header or the
     * response is a {@code 304 Not Modified}.
     *
     * @param request current request passed to endpoint providers
     * @param response response to which the header may be added
     */
    @ResponseFilter
    void filter(HttpRequest<?> request, MutableHttpResponse<?> response) {
        if (response.code() != HttpStatus.NOT_MODIFIED.getCode() && !response.getHeaders().contains(ReportingEndpoints.HEADER_NAME)) {
            List<ReportingEndpoint> endpoints = new ArrayList<>(reportingEndpoints);
            Set<String> names = new HashSet<>(reportingEndpointNames);
            for (ReportingEndpointProvider provider : reportingEndpointProviders) {
                ReportingEndpoint endpoint = provider.reportingEndpoint(request);
                if (ReportingEndpointUtils.isValid(endpoint)) {
                    if (names.add(endpoint.getName())) {
                        endpoints.add(endpoint);
                    } else {
                        // The name passed the key grammar, so it is safe to log.
                        LOG.warn("Ignoring the reporting endpoint named \"{}\" supplied by {}: another endpoint already uses that name",
                            endpoint.getName(), provider.getClass().getName());
                    }
                } else if (endpoint != null) {
                    // The rejected name may derive from the request, so it is not logged.
                    LOG.warn("Ignoring the reporting endpoint supplied by {}: it has no URL, or its name is not a valid Structured Fields dictionary key (RFC 8941) matching {}",
                        provider.getClass().getName(), ReportingEndpointUtils.KEY_GRAMMAR);
                }
            }
            if (!endpoints.isEmpty()) {
                response.header(ReportingEndpoints.HEADER_NAME, new ReportingEndpoints(endpoints).toString());
            }
        }
    }
}
